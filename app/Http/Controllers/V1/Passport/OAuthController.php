<?php

namespace App\Http\Controllers\V1\Passport;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Models\InviteCode;
use App\Services\AuthService;
use App\Jobs\SendEmailJob;
use App\Utils\CacheKey;
use App\Utils\Helper;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Exception\RequestException;

// 辅助函数：Base64 URL 安全编码
if (!function_exists('base64url_encode')) {
    function base64url_encode($data) {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}

// 辅助函数：Base64 URL 安全解码
if (!function_exists('base64url_decode')) {
    function base64url_decode($data) {
        return base64_decode(str_pad(strtr($data, '-_', '+/'), strlen($data) % 4, '=', STR_PAD_RIGHT));
    }
}

// 安全日志函数
if (!function_exists('safe_error_log')) {
    function safe_error_log($message, $file_suffix = 'oauth_debug') {
        // 只有在 APP_DEBUG 为 true 时才生成日志
        if (!config('app.debug')) {
            return;
        }

        $logDir = storage_path('logs');
        if (!is_dir($logDir)) {
            mkdir($logDir, 0755, true);
        }
        $log_message = "[" . date('Y-m-d H:i:s') . "] " . $message . "\n";
        file_put_contents("{$logDir}/{$file_suffix}.log", $log_message, FILE_APPEND | LOCK_EX);
    }
}


class OAuthController extends Controller
{
    /**
     * 统一 OAuth 入口 (POST)
     * 接收 type (google), code (invite_code), redirect (frontend redirect url)
     * 返回 Google OAuth 的 URL，供前端在新窗口打开
     */
    public function auth(Request $request)
    {
        // 从 POST 请求体中获取参数
        $type = $request->input('type');
        $code = $request->input('code', ''); // 邀请码
        // --- 修正：获取前端传来的 redirect URL ---
        $frontendRedirectUrl = $request->input('redirect', ''); // 前端提供的最终重定向地址 (e.g., http://localhost:8080/verify.html)

        if (!$type) {
            return response()->json(['error' => 'Missing type parameter'], 400);
        }
        if ($type === 'google' && $frontendRedirectUrl !== '') {
            $redirectParts = parse_url((string) $frontendRedirectUrl);
            if ($redirectParts === false || !$this->isAllowedRedirect($redirectParts)) {
                return response()->json(['error' => 'redirect url is not allowed'], 400);
            }
        }

        if ($type === 'google') {
            // --- 从配置读取 Google OAuth 配置 ---
            $googleClientId = config('services.google.client_id');

            if (!$googleClientId) {
                Log::error("Google OAuth Client ID is not configured.");
                return response()->json(['error' => 'Google OAuth is not properly configured on the server.'], 500);
            }

            // --- 固定 Google Redirect URI (回调地址) ---
            // *** 这个是关键：必须是在 Google Cloud Console 中注册的那个固定的后端回调地址 ***
            $googleCallbackUri = url('/api/v1/passport/oauth/google/callback');

            // --- 将 redirect URL 与邀请码一起编码作为 state 参数传递 ---
            $statePayload = json_encode([
                'r' => $frontendRedirectUrl,
                'i' => (string)$code,
            ]);
            $state = base64url_encode($statePayload);

            // --- 构造 Google 授权 URL ---
            $authUrl = 'https://accounts.google.com/o/oauth2/auth?' . http_build_query([
                    'client_id' => $googleClientId,
                    'redirect_uri' => $googleCallbackUri, // *** 使用固定的后端回调 URI ***
                    'scope' => 'email profile', // 请求访问邮箱和基本资料
                    'response_type' => 'code', // 请求 Authorization Code
                    'access_type' => 'offline', // 请求 refresh token (可选)
                    'prompt' => 'consent', // 强制显示同意界面 (可选)
                    'state' => $state // *** 传递编码后的 redirect URL ***
                ]);

            // --- 返回包含 Google 授权 URL 的 JSON 响应 ---
            return response()->json([
                'data' => [
                    'url' => $authUrl
                ]
            ]);

        } else if ($type === 'telegram') {
            $telegramUrl = url('/api/v1/passport/oauth/telegram');
            if (!empty($code)) {
                $telegramUrl .= '?code=' . urlencode((string)$code);
            }
            return response()->json([
                'data' => [
                    'url' => $telegramUrl // Telegram 直接跳转到后端处理地址，邀请码透传
                ]
            ]);
        } else {
            return response()->json(['error' => 'Unsupported OAuth type'], 400);
        }
    }

    /**
     * Google OAuth 回调处理 (GET)
     * 处理 Google 返回的 Authorization Code，并用它换取 Access Token 和用户信息
     * 然后根据 URL 参数中的 redirect URL 进行最终跳转。
     */
    public function handleGoogleCallback(Request $request)
    {
        // --- 1. 准备变量 ---
        $frontendCallbackUrl = ''; // 从 URL 参数或 state 中读取的前端 URL
        $stateInviteCode = '';     // 从 state 中提取的邀请码（前端在发起 OAuth 时携带）
        $token = null;             // V2Board 返回的 token
        $errorMessage = null;      // 错误信息

        try {
            if (config('app.debug')) {
                Log::info("Google OAuth Callback initiated", ['query_params' => $request->all()]);
            }

            // --- 2. 从 URL 查询参数或 Google state 参数获取 redirect URL ---
            // Google 推荐使用 state 参数来防止 CSRF，我们可以借用它来传递 redirect URL + 邀请码
            $state = $request->input('state', '');
            if (!empty($state)) {
                $stateRaw = base64url_decode($state);
                // 优先尝试新格式（JSON：{r, i}），失败时兼容旧格式（state 即纯 URL）
                $stateData = json_decode($stateRaw, true);
                if (is_array($stateData) && isset($stateData['r'])) {
                    $frontendCallbackUrl = (string)$stateData['r'];
                    $stateInviteCode = isset($stateData['i']) ? (string)$stateData['i'] : '';
                } else {
                    $frontendCallbackUrl = $stateRaw;
                }
                $stateUrl = parse_url($frontendCallbackUrl);
                if ($frontendCallbackUrl !== '' && ($stateUrl === false || !$this->isAllowedRedirect($stateUrl))) {
                    return response('redirect url is not allowed', 400);
                }
                if (config('app.debug')) {
                    Log::info("Retrieved data from 'state' parameter", [
                        'decoded_url' => $frontendCallbackUrl,
                        'invite_code_present' => $stateInviteCode !== ''
                    ]);
                }
            }

            // 如果 state 里没有，或者解码失败，可以 fallback 到一个默认 URL（不太理想）
            if (empty($frontendCallbackUrl)) {
                $errorMsg = "No frontend callback URL found in 'state' parameter.";
                if (config('app.debug')) {
                    Log::warning($errorMsg);
                }
                $errorMessage = $errorMsg;
                // 没有前端 URL，无法跳转，直接抛出异常到 catch 块
                throw new \Exception($errorMsg);
            }

            // --- 3. 从配置读取 Google OAuth 配置 ---
            $googleClientId = config('services.google.client_id');
            $googleClientSecret = config('services.google.client_secret');

            if (!$googleClientId || !$googleClientSecret) {
                $errorMsg = "Google OAuth credentials (Client ID or Secret) are not configured.";
                if (config('app.debug')) {
                    Log::error($errorMsg);
                }
                $errorMessage = $errorMsg;
                throw new \Exception($errorMsg);
            }

            // --- 4. 从回调 URL 获取 Authorization Code ---
            $authorizationCode = $request->input('code');
            if (!$authorizationCode) {
                $errorMsg = "Google OAuth callback missing 'code' parameter.";
                if (config('app.debug')) {
                    Log::warning($errorMsg, ['query_params' => $request->all()]);
                }
                $errorMessage = $errorMsg;
                throw new \Exception($errorMsg);
            }

            // --- 5. 使用 Authorization Code 换取 Access Token ---
            $httpClient = new GuzzleClient();
            try {
                if (config('app.debug')) {
                    Log::info("Exchanging code for token", ['code' => $authorizationCode]);
                }
                $tokenResponse = $httpClient->post('https://oauth2.googleapis.com/token', [
                    'form_params' => [
                        'client_id' => $googleClientId,
                        'client_secret' => $googleClientSecret,
                        'code' => $authorizationCode,
                        'grant_type' => 'authorization_code',
                        // *** 再次强调：必须使用与请求时完全一致的 redirect_uri ***
                        'redirect_uri' => url('/api/v1/passport/oauth/google/callback'),
                    ]
                ]);
                $tokenData = json_decode($tokenResponse->getBody(), true);
                if (config('app.debug')) {
                    Log::info("Token exchange successful", ['access_token_exists' => isset($tokenData['access_token'])]);
                }
            } catch (RequestException $e) {
                $errorMessage = 'Google OAuth Token Exchange HTTP request failed.';
                $context = ['exception' => $e->getMessage()];
                if ($e->hasResponse()) {
                    $context['response_body'] = $e->getResponse()->getBody()->getContents();
                    $context['response_status'] = $e->getResponse()->getStatusCode();
                }
                if (config('app.debug')) {
                    Log::error($errorMessage, $context);
                }
                $errorMessage = 'Network error during Google token exchange.';
                throw new \Exception($errorMessage); // 抛出到外层 catch
            }

            $accessToken = $tokenData['access_token'] ?? null;
            if (!$accessToken) {
                $errorMsg = "Failed to obtain access token from Google.";
                if (config('app.debug')) {
                    Log::error($errorMsg, ['token_response' => $tokenData]);
                }
                $errorMessage = $errorMsg;
                throw new \Exception($errorMsg);
            }

            // --- 6. 使用 Access Token 获取用户信息 ---
            try {
                if (config('app.debug')) {
                    Log::info("Fetching user info with access token");
                }
                $userResponse = $httpClient->get('https://www.googleapis.com/oauth2/v2/userinfo', [
                    'headers' => [
                        'Authorization' => 'Bearer ' . $accessToken
                    ]
                ]);
                $googleUserData = json_decode($userResponse->getBody(), true);
                if (config('app.debug')) {
                    Log::info("User info fetched", ['email' => $googleUserData['email'] ?? 'N/A']);
                }
            } catch (RequestException $e) {
                $errorMessage = 'Google OAuth User Info HTTP request failed.';
                $context = ['exception' => $e->getMessage()];
                if ($e->hasResponse()) {
                    $context['response_body'] = $e->getResponse()->getBody()->getContents();
                    $context['response_status'] = $e->getResponse()->getStatusCode();
                }
                if (config('app.debug')) {
                    Log::error($errorMessage, $context);
                }
                $errorMessage = 'Network error while fetching user info from Google.';
                throw new \Exception($errorMessage); // 抛出到外层 catch
            }

            $email = $googleUserData['email'] ?? null;
            $name = $googleUserData['name'] ?? null;

            // 邮箱未经 Google 验证的账号不能用来登录本站同邮箱账号
            if ($email && isset($googleUserData['verified_email']) && !$googleUserData['verified_email']) {
                $errorMessage = 'Google account email is not verified.';
                throw new \Exception($errorMessage);
            }

            if (!$email) {
                $errorMsg = "Google did not provide an email address.";
                if (config('app.debug')) {
                    Log::warning($errorMsg, ['google_user_data' => $googleUserData]);
                }
                $errorMessage = $errorMsg;
                throw new \Exception($errorMsg);
            }

            // --- 7. 邀请码从 state 中提取（在第 2 步已解码） ---
            $inviteCode = $stateInviteCode;

            // --- 8. 调用内部登录/注册逻辑 ---
            if (config('app.debug')) {
                Log::info("Calling internal OAuth login/register logic", ['email' => $email]);
            }
            $result = $this->oauthLoginInternal($email, $name, $inviteCode, $request);
            if (config('app.debug')) {
                Log::info("Internal OAuth login/register result", ['success' => $result['success'] ?? false]);
            }

            if ($result['success']) {
                $token = $result['token'];
                $authData = $result['auth_data'];
                if (config('app.debug')) {
                    Log::info("Login/Register successful, got token", ['token' => $token]);
                }
                // 成功，token 已准备好，errorMessage 为 null
            } else {
                $errorMessage = $result['message'] ?? 'Unknown error during Google login/registration.';
                if (config('app.debug')) {
                    Log::error("Login/Register failed", ['error' => $errorMessage, 'email' => $email]);
                }
                throw new \Exception($errorMessage); // 抛出到外层 catch
            }

        } catch (\Exception $e) {
            // --- 捕获所有异常 ---
            // 如果 errorMessage 还没被设置（比如不是由业务逻辑错误引起的），则设置为通用错误
            if (!$errorMessage) {
                $errorMessage = 'An internal error occurred during Google authentication.';
            }
            if (config('app.debug')) {
                Log::error("Google OAuth Callback Error (caught): " . $e->getMessage(), ['exception' => $e]);
            }
            // token 保持为 null
            // errorMessage 已经在上面设置了

        } finally {
            // --- 9. 唯一出口：执行最终跳转 ---
            // 无论 try 成功还是 catch 捕获到异常，都必须走到这里

            if (config('app.debug')) {
                Log::info("Preparing final redirect", [
                    'frontend_url' => $frontendCallbackUrl,
                    'token_provided' => !empty($token),
                    'error_message' => $errorMessage
                ]);
            }

            // --- 10. 构造最终跳转 URL ---
            if (!empty($frontendCallbackUrl)) {
                // 目标格式: http://localhost:8080/verify.html?token=XYZ
                // 或者:     http://localhost:8080/verify.html?error=...

                $parsedUrl = parse_url($frontendCallbackUrl);
                // 登录态会拼在跳转地址上，只允许跳回本站或白名单内的前端域名
                if ($parsedUrl !== false && !$this->isAllowedRedirect($parsedUrl)) {
                    return response('redirect url is not allowed', 400);
                }
                if ($parsedUrl !== false) {
                    $scheme = $parsedUrl['scheme'] ?? 'http';
                    $host = $parsedUrl['host'] ?? '';
                    $port = isset($parsedUrl['port']) ? ':' . $parsedUrl['port'] : '';
                    $path = $parsedUrl['path'] ?? '/';
                    $query = $parsedUrl['query'] ?? ''; // 保留原始查询参数

                    $baseUrl = $scheme . '://' . $host . $port . $path;
                    if ($query) {
                        $baseUrl .= '?' . $query; // 保留原始查询
                    }

                    // 构造我们自己的查询参数 (token 或 error)
                    $ourQueryParams = [];
                    if (!empty($token)) {
                        // 传递与 AuthController 相同的三个字段作为独立参数
                        $ourQueryParams['token'] = $token;
                        $ourQueryParams['is_admin'] = $authData['is_admin'] ?? 0;
                        $ourQueryParams['auth_data'] = $authData['auth_data'] ?? '';
                    } else if (!empty($errorMessage)) {
                        // 确保错误信息被正确编码
                        $ourQueryParams['error'] = urlencode($errorMessage);
                    }
                    $ourQueryString = !empty($ourQueryParams) ? '?' . http_build_query($ourQueryParams) : '';

                    // 拼接最终 URL: base_url + our_query_string
                    $finalUrl = $baseUrl . $ourQueryString;


                    // --- 11. 执行跳转 ---
                    return redirect()->to($finalUrl);

                } else {
                    Log::error("Failed to parse frontend callback URL", ['url' => $frontendCallbackUrl]);
                    // 如果解析失败，fallback 到后端错误页
                    return redirect()->to(url('/#/login?error=' . urlencode('Failed to process redirect URL.')));
                }

            } else {
                // 如果没有前端 URL (理论上不应发生，因为前面已经检查并抛出异常)
                Log::critical("Critical: frontendCallbackUrl is empty in finally block. This should not happen.");
                return redirect()->to(url('/#/login?error=' . urlencode('Critical error: Missing redirect destination.')));
            }
        }
    }


    /**
     * 第三方登录完成后的跳转地址是否可信：
     * 站点 URL(app_url)、当前接口域名，以及 config/v2board.php 里 oauth_redirect_hosts（逗号分隔）列出的前端域名
     */
    private function isAllowedRedirect(array $parsedUrl)
    {
        $host = strtolower($parsedUrl['host'] ?? '');
        if ($host === '' || !in_array(strtolower($parsedUrl['scheme'] ?? ''), ['http', 'https'], true)) return false;
        if (isset($parsedUrl['user']) || isset($parsedUrl['pass'])) return false;
        $allowed = array_map('trim', explode(',', (string) config('v2board.oauth_redirect_hosts', '')));
        $allowed[] = (string) parse_url((string) config('v2board.app_url'), PHP_URL_HOST);
        $allowed[] = request()->getHost();
        return in_array($host, array_filter(array_map('strtolower', $allowed)), true);
    }

    /**
     * Telegram 登录入口 (GET 请求)
     * 生成一个唯一的 hash 值，供用户发送给 Telegram 机器人
     */
    public function handleTelegramLogin(Request $request)
    {
        // 1. 生成21位唯一的 hash 值
        $hash = Helper::generateTelegramLoginCode(21);

        // 2. 将 hash 值存储到缓存中，设置过期时间（例如5分钟）
        $cacheKey = CacheKey::get('TELEGRAM_LOGIN_HASH', $hash);
        Cache::put($cacheKey, $hash, 300); // 5分钟过期

        // 2.1 如果前端带了邀请码，单独存一份和 hash 关联
        $inviteCode = trim((string)$request->input('code', ''));
        if ($inviteCode !== '') {
            Cache::put(CacheKey::get('TELEGRAM_LOGIN_INVITE', $hash), $inviteCode, 300);
        }

        // 3. 返回 hash 值给前端
        return response([
            'data' => [
                'hash' => $hash,
                'expires_in' => 300 // 过期时间（秒）
            ]
        ]);
    }

    /**
     * 内部 OAuth 登录/注册逻辑 (模仿 AuthController::register 的核心部分，但移除验证码等验证)
     * @param string $email
     * @param string $name (Google 用户名)
     * @param string $inviteCode (可选, 前端传入的邀请码)
     * @param Request $request (可选, 请求对象用于获取 IP 和 User Agent)
     * @return array ['success' => bool, 'token' => string|null, 'message' => string|null, 'plain_password' => string|null]
     */
    private function oauthLoginInternal($email, $name, $inviteCode = '', $request = null)
    {
        // --- 在 try 块开始时记录入口信息 ---
        safe_error_log("oauthLoginInternal called with: email={$email}, name={$name}, inviteCode={$inviteCode}", 'oauth_internal');

        try {
            // --- 1. 检查用户是否已存在 ---
            $user = User::where('email', $email)->first();
            $userExists = !!$user; // 记录用户是否已存在
            safe_error_log("User lookup result: " . ($user ? 'User found' : 'User not found'), 'oauth_internal');

            // --- 2. 如果用户不存在，则执行注册逻辑 ---
            if (!$user) {
                // --- 2.0 检查站点是否已关闭新用户注册 ---
                if ((int) config('v2board.stop_register', 0)) {
                    safe_error_log("Registration is closed; refusing to create new account for email: {$email}", 'oauth_internal');
                    return [
                        'success' => false,
                        'token' => null,
                        'message' => '本站已关闭注册'
                    ];
                }

                // --- 2.0.1 强制邀请检查（与 AuthController::register 保持一致）---
                if ((int) config('v2board.invite_force', 0)) {
                    if (empty($inviteCode)) {
                        safe_error_log("Invite force enabled but no invite code provided for {$email}", 'oauth_internal');
                        return [
                            'success' => false,
                            'token' => null,
                            'message' => '必须使用邀请码才能注册'
                        ];
                    }
                    $inviteCheck = InviteCode::where('code', $inviteCode)
                        ->where('status', 0)
                        ->first();
                    if (!$inviteCheck) {
                        safe_error_log("Invite force enabled and invite code is invalid: {$inviteCode} for {$email}", 'oauth_internal');
                        return [
                            'success' => false,
                            'token' => null,
                            'message' => '邀请码无效或已被使用'
                        ];
                    }
                }

                // --- 2.1 生成随机密码 ---
                $password = Str::random(12);
                safe_error_log("Generated password for new user: {$password} (for email: {$email})", 'oauth_internal'); // 仅供调试，生产环境不要记录密码

                // --- 2.2 创建新用户实例 ---
                $user = new User();
                $user->email = $email;
                $user->password = password_hash($password, PASSWORD_DEFAULT);
                $user->uuid = Helper::guid(true);
                $user->token = Helper::guid();
                // --- 2.3 设置默认用户名 (如果有) ---
                // 注意：v2_user 表中没有 'name' 字段，所以不能直接设置 $user->name
                // 如果需要存储用户名，可以考虑使用 'remarks' 字段或其他自定义字段
                // 例如：$user->remarks = "Google User: " . $name;

                // --- 2.4 处理邀请码逻辑 (如果提供了邀请码) ---
                if (!empty($inviteCode)) {
                    safe_error_log("Attempting to find invite code: {$inviteCode}", 'oauth_internal');
                    $inviteCodeRecord = InviteCode::where('code', $inviteCode)
                        ->where('status', 0)
                        ->first();
                    if ($inviteCodeRecord) {
                        safe_error_log("Invite code found and valid, assigning to user.", 'oauth_internal');
                        $user->invite_user_id = $inviteCodeRecord->user_id ? $inviteCodeRecord->user_id : null;
                        if (!(int)config('v2board.invite_never_expire', 0)) {
                            $inviteCodeRecord->status = 1;
                            $inviteCodeRecord->save();
                            safe_error_log("Invite code status updated to used.", 'oauth_internal');
                        }
                    } else {
                        safe_error_log("Invite code '{$inviteCode}' not found or already used.", 'oauth_internal');
                        // 注意：如果邀请码无效且强制邀请未开启，我们仍会注册用户。
                        // 这与 AuthController@register 的行为一致（它在 invite_force=1 时才检查）。
                        // 如果你想在邀请码无效时拒绝注册，可以在这里 abort(500, ...)
                    }
                }
                // --- 2.5 处理试用计划逻辑 (如果配置了试用计划) ---
                $tryOutPlanId = (int)config('v2board.try_out_plan_id', 0);
                if ($tryOutPlanId) {
                    safe_error_log("Try-out plan ID configured: {$tryOutPlanId}", 'oauth_internal');
                    $plan = \App\Models\Plan::find($tryOutPlanId);
                    if ($plan) {
                        safe_error_log("Try-out plan found: {$plan->name} (ID: {$plan->id})", 'oauth_internal');
                        $user->transfer_enable = $plan->transfer_enable * 1073741824;
                        $user->device_limit = $plan->device_limit;
                        $user->plan_id = $plan->id;
                        $user->group_id = $plan->group_id;
                        $user->expired_at = time() + (config('v2board.try_out_hour', 1) * 3600);
                        $user->speed_limit = $plan->speed_limit;
                    } else {
                        safe_error_log("Try-out plan ID {$tryOutPlanId} not found in database!", 'oauth_internal');
                    }
                }

                // --- 2.6 设置邮件提醒默认值 ---
                $user->remind_expire = (int) config('v2board.remind_expire_default', 1);
                $user->remind_traffic = (int) config('v2board.remind_traffic_default', 1);

                // --- 2.7 保存用户 ---
                safe_error_log("Attempting to save new user...", 'oauth_internal');
                if (!$user->save()) {
                    $errorMsg = 'Failed to save new user.';
                    safe_error_log($errorMsg, 'oauth_internal');
                    return [
                        'success' => false,
                        'token' => null,
                        'message' => $errorMsg
                    ];
                }
                safe_error_log("New user saved successfully. User ID: {$user->id}", 'oauth_internal');

                // --- 2.8 发送欢迎邮件 ---
                // 注意：对于 Telegram 用户，不发送欢迎邮件，因为邮箱是构造的
                // 只有真实的邮箱地址才发送欢迎邮件
                if (strpos($user->email, 'tg_') !== 0) {
                    // 非 Telegram 用户才发送欢迎邮件
                    safe_error_log("Dispatching welcome email job...", 'oauth_internal');
                    SendEmailJob::dispatch([
                        'email' => $user->email,
                        'subject' => __('Welcome to :app_name - Your account info', [
                            'app_name' => config('v2board.app_name', 'V2Board')
                        ]),
                        'template_name' => 'googleWelcome', // 确保你有这个模板
                        'template_value' => [
                            'name'     => $user->email,
                            'email'    => $user->email,
                            'password' => $password, // 调试用
                            'app_name' => config('v2board.app_name', 'V2Board'),
                            'url'      => config('v2board.app_url')
                        ]
                    ]);
                    safe_error_log("Welcome email job dispatched.", 'oauth_internal');
                } else {
                    safe_error_log("Skipping welcome email for Telegram user with constructed email.", 'oauth_internal');
                }

                // --- 2.9 注册后处理 ---
                $user->last_login_at = time();
                $user->save();
                safe_error_log("User last_login_at updated.", 'oauth_internal');

            } else {
                // --- 3. 用户已存在，检查是否被封禁 ---
                safe_error_log("Existing user found. Checking ban status...", 'oauth_internal');
                if ($user->banned) {
                    $errorMsg = 'Your account has been suspended.';
                    safe_error_log($errorMsg, 'oauth_internal');
                    return [
                        'success' => false,
                        'token' => null,
                        'message' => $errorMsg
                    ];
                }
                // 管理员/员工账号不允许通过第三方登录（Telegram / Google）获取会话，只能用密码登录：
                // 第三方登录的身份凭据（Telegram 绑定、登录码、OAuth 跳转）一旦被冒用，不能直接换到后台权限
                if ($user->is_admin || $user->is_staff) {
                    safe_error_log("Refused third-party login for admin/staff user ID: {$user->id}", 'oauth_internal');
                    return [
                        'success' => false,
                        'token' => null,
                        'message' => '管理员账号请使用邮箱和密码登录'
                    ];
                }
                // 可以选择在此更新 last_login_at，但通常在生成 token 时处理
            }

            // --- 4. 生成 Auth Data (Token) ---
            safe_error_log("Generating auth token for user ID: {$user->id}", 'oauth_internal');
            $authService = new AuthService($user);
            // 我们需要完整的 auth_data，所以直接生成
            // 注意：generateAuthData 需要一个 Request 对象来获取 IP 和 User Agent
            $authData = $authService->generateAuthData($request);
            $token = $authData['token'] ?? null;

            if (!$token) {
                $errorMsg = 'Failed to generate authentication token.';
                safe_error_log($errorMsg, 'oauth_internal');
                return [
                    'success' => false,
                    'token' => null,
                    'auth_data' => null,
                    'plain_password' => null,
                    'message' => $errorMsg
                ];
            }
            safe_error_log("Auth token generated successfully.", 'oauth_internal');
            // 调试日志：确认 oauthLoginInternal 即将返回成功
            safe_error_log("oauthLoginInternal about to return success", 'oauth_internal_debug');

            return [
                'success' => true,
                'token' => $token,
                'auth_data' => $authData,
                'plain_password' => (!$userExists) ? $password : null, // 只有新用户才返回明文密码
                'message' => null
            ];

        } catch (\Exception $e) {
            $errorMsg = "Internal OAuth Login Error: " . $e->getMessage();
            $traceMsg = "Stack trace: " . $e->getTraceAsString();
            safe_error_log($errorMsg . "\n" . $traceMsg, 'oauth_internal_error'); // 记录到错误日志
            Log::error($errorMsg, ['exception' => $e, 'email' => $email]);
            return [
                'success' => false,
                'token' => null,
                'message' => 'An internal error occurred during login/registration.'
            ];
        }
    }


    /**
     * Telegram 机器人回调处理
     * 验证用户发送的 hash 值，并执行登录逻辑
     */
    public function handleTelegramBotCallback(Request $request)
    {
        $this->debugLog("START");

        if (config('app.debug')) {
            Log::info("=== FULLY ENTERING handleTelegramBotCallback ===");
        }

        // 1. 获取 Telegram 机器人发送的数据
        $this->debugLog("Step 1: Getting request inputs");
        $tgId = $request->input('id');
        $hash = $request->input('hash'); // 这是用户发送给机器人的 hash
        $message = $request->input('message');
        $this->debugLog("Step 1: Got request inputs", ['id' => $tgId, 'hash' => $hash]);

        if (config('app.debug')) {
            Log::info("Raw request inputs", ['id' => $tgId, 'hash' => $hash, 'message' => $message]);
        }

        if (!$tgId || !$hash) {
            $this->debugLog("Step 1 ERROR: Missing required parameters", ['tg_id' => $tgId, 'hash' => $hash]);
            if (config('app.debug')) {
                Log::error("Missing required parameters in handleTelegramBotCallback", ['tg_id' => $tgId, 'hash' => $hash]);
            }
            return response()->json(['error' => 'Missing required parameters'], 400);
        }

        // 2. 验证 hash 值是否存在且未过期
        $this->debugLog("Step 2: Validating hash");
        $cacheKey = CacheKey::get('TELEGRAM_LOGIN_HASH', $hash);
        $this->debugLog("Step 2: Cache key for validation", ['cache_key' => $cacheKey]);
        if (config('app.debug')) {
            \Log::info("Checking TELEGRAM_LOGIN_HASH cache key", ['cache_key' => $cacheKey]);
        }
        $cachedHash = Cache::get($cacheKey);
        $this->debugLog("Step 2: Retrieved cached hash", ['cached_value' => $cachedHash, 'expected_hash' => $hash]);
        if (config('app.debug')) {
            \Log::info("Retrieved cached hash", ['cached_value' => $cachedHash, 'expected_hash' => $hash]);
        }

        if ($cachedHash !== $hash) {
            $this->debugLog("Step 2 ERROR: Invalid or expired hash", ['provided_hash' => $hash, 'cached_hash' => $cachedHash]);
            if (config('app.debug')) {
                \Log::warning("Invalid or expired hash", ['provided_hash' => $hash, 'cached_hash' => $cachedHash]);
            }
            return response()->json(['error' => 'Invalid or expired hash'], 400);
        }

        // 3. 删除已使用的 hash 值
        $this->debugLog("Step 3: Removing used hash from cache");
        Cache::forget($cacheKey);
        $this->debugLog("Step 3: Removed used hash from cache", ['cache_key' => $cacheKey]);
        if (config('app.debug')) {
            \Log::info("Removed used TELEGRAM_LOGIN_HASH from cache", ['cache_key' => $cacheKey]);
        }

        // 4. 检查用户是否已绑定 Telegram ID
        $this->debugLog("Step 4: Checking if user is already bound to Telegram ID");
        $user = User::where('telegram_id', $tgId)->first();
        $userExistedBeforeOAuth = false; // 标记用户在调用 oauthLoginInternal 之前是否已存在于数据库
        $this->debugLog("Step 4: User lookup result", ['user_found' => !is_null($user), 'tg_id' => $tgId]);

        if ($user && $user->telegram_login !== null && (int) $user->telegram_login === 0) {
            // 该绑定是凭订阅链接 /bind 建立的：订阅链接不是登录凭据，不能借它换登录态
            return response()->json(['error' => '该账号是通过订阅链接绑定的 Telegram，不能用 Telegram 登录，请使用邮箱和密码登录'], 403);
        }

        if ($user) {
            $userExistedBeforeOAuth = true;
            $this->debugLog("Step 4: User already bound", ['user_id' => $user->id, 'tg_id' => $tgId]);
            if (config('app.debug')) {
                \Log::info("User already bound to Telegram ID", ['user_id' => $user->id, 'tg_id' => $tgId]);
            }
        } else {
            // 用户未通过 telegram_id 绑定，检查是否通过邮箱注册过 (针对 tg_xxx@xxx 邮箱的旧用户)
            $this->debugLog("Step 4: User not bound, checking by email");
            $appUrlHost = parse_url(config('v2board.app_url'), PHP_URL_HOST) ?: 'yourdomain.com';
            $email = "tg_{$tgId}@{$appUrlHost}";
            $this->debugLog("Step 4: Checking for existing user by email", ['email' => $email]);
            $user = User::where('email', $email)->first();
            $this->debugLog("Step 4: User found by email", ['user_found' => !is_null($user), 'email' => $email]);
            if (config('app.debug')) {
                \Log::info("Checked for existing user by email", ['email' => $email, 'user_found' => !is_null($user)]);
            }

            if ($user) {
                // 找到通过邮箱存在的旧用户，绑定 Telegram ID
                $this->debugLog("Step 4: Binding Telegram ID to existing user", ['user_id' => $user->id, 'tg_id' => $tgId]);
                $user->telegram_id = $tgId;
                $user->telegram_login = 1;
                if (!$user->save()) {
                    $this->debugLog("Step 4 ERROR: Failed to bind Telegram ID", ['user_id' => $user->id, 'tg_id' => $tgId]);
                    if (config('app.debug')) {
                        \Log::error("Failed to bind Telegram ID to existing user", ['user_id' => $user->id, 'tg_id' => $tgId]);
                    }
                    return response()->json(['error' => 'Failed to bind Telegram account'], 500);
                }
                $userExistedBeforeOAuth = true; // 该用户在 oauthLoginInternal 调用前已存在
                $this->debugLog("Step 4: Telegram ID bound successfully", ['user_id' => $user->id, 'tg_id' => $tgId]);
                if (config('app.debug')) {
                    \Log::info("Bound Telegram ID to existing user", ['user_id' => $user->id, 'tg_id' => $tgId]);
                }
            } else {
                $this->debugLog("Step 4: No existing user found by email, will create new user");
            }
            // 如果 $user 仍为 null，则表示这是一个完全的新用户，将在 oauthLoginInternal 中创建
        }

        // 5. 执行登录或注册逻辑
        // 构造邮箱：如果用户已存在，则使用其邮箱；否则构造一个临时邮箱用于新用户创建
        $this->debugLog("Step 5: Preparing email for oauthLoginInternal");
        $email = $user ? $user->email : "tg_{$tgId}@" . (parse_url(config('v2board.app_url'), PHP_URL_HOST) ?: 'yourdomain.com');
        $firstName = $request->input('first_name', 'TG User');
        $name = $firstName;
        $this->debugLog("Step 5: Email prepared", ['email' => $email]);

        $this->debugLog("Step 5: Calling internal OAuth login/register logic for Telegram", [
            'email' => $email,
            'tg_id' => $tgId,
            'user_existed_before' => $userExistedBeforeOAuth
        ]);
        if (config('app.debug')) {
            \Log::info("Calling internal OAuth login/register logic for Telegram", [
                'email' => $email,
                'tg_id' => $tgId,
                'user_existed_before' => $userExistedBeforeOAuth
            ]);
        }

        // 5.1 取出之前与 hash 关联的邀请码（前端在 /oauth/telegram 时存入）
        $inviteCacheKey = CacheKey::get('TELEGRAM_LOGIN_INVITE', $hash);
        $inviteCode = (string)Cache::get($inviteCacheKey, '');
        if ($inviteCode !== '') {
            Cache::forget($inviteCacheKey); // 立即清除避免重用
            $this->debugLog("Step 5: Retrieved invite code from cache", ['has_invite' => true]);
        }

        // 使用 try...catch 捕获 oauthLoginInternal 中可能抛出的异常
        $this->debugLog("Step 5: Calling oauthLoginInternal");
        try {
            $result = $this->oauthLoginInternal($email, $name, $inviteCode, $request);
            $this->debugLog("Step 5: oauthLoginInternal returned");
        } catch (\Exception $e) {
            $error_msg = "Step 5 EXCEPTION in oauthLoginInternal: " . $e->getMessage();
            $this->debugLog($error_msg);
            error_log("[" . date('Y-m-d H:i:s') . "] Exception in oauthLoginInternal: " . $e->getMessage() . PHP_EOL . $e->getTraceAsString() . PHP_EOL, 3, storage_path('logs/debug.log'));
            flush();
            if (config('app.debug')) {
                \Log::error("Exception in oauthLoginInternal", ['message' => $e->getMessage(), 'trace' => $e->getTraceAsString()]);
            }
            return response()->json(['error' => 'Internal error during login'], 500);
        }

        // 调试日志：确认 handleTelegramBotCallback 接收到了 oauthLoginInternal 的返回值
        $this->debugLog("Step 5: oauthLoginInternal returned", $result);
        \Log::info("oauthLoginInternal returned to handleTelegramBotCallback", [
            'type' => gettype($result),
            'keys' => is_array($result) ? array_keys($result) : 'N/A'
        ]);

        // 检查 $result 是否为数组且包含 'success' 键
        $this->debugLog("Step 5: Checking result structure");
        if (!is_array($result)) {
            $this->debugLog("Step 5 ERROR: oauthLoginInternal did not return an array", ['result' => $result, 'type' => gettype($result)]);
            \Log::error("oauthLoginInternal did not return an array", ['result' => $result, 'type' => gettype($result)]);
            return response()->json(['error' => 'Internal error: Invalid return type from oauthLoginInternal'], 500);
        }

        if (!array_key_exists('success', $result)) {
            $this->debugLog("Step 5 ERROR: oauthLoginInternal return array missing 'success' key", ['result' => $result]);
            \Log::error("oauthLoginInternal return array missing 'success' key", ['result' => $result]);
            return response()->json(['error' => 'Internal error: Missing success key from oauthLoginInternal'], 500);
        }

        $this->debugLog("Step 5: Result success", ['success' => $result['success']]);

        if ($result['success']) {
            $this->debugLog("SUCCESS BRANCH: Entered if (result['success']) block");
            \Log::info("Entered if (\$result['success']) block", ['success_value' => $result['success']]);

            $this->debugLog("SUCCESS BRANCH: Extracting token, authData, plainPassword");
            $token = $result['token'];
            $authData = $result['auth_data'];
            $plainPassword = $result['plain_password'];
            \Log::info("Telegram login/register process successful via oauthLoginInternal", [
                'token_provided' => !empty($token),
                'tg_id' => $tgId,
                'user_id' => $result['auth_data']['user']['id'] ?? 'N/A'
            ]);

            // --- 新增：存储登录结果供前端轮询获取 ---
            $this->debugLog("SUCCESS BRANCH: About to store login result in cache", [
                'tg_id' => $tgId,
                'hash' => $hash,
                'result_success' => $result['success'] ?? false,
                'user_email' => $email ?? 'N/A'
            ]);
            \Log::info("About to store Telegram login result", [
                'tg_id' => $tgId,
                'result_success' => $result['success'] ?? false,
                'user_email' => $email ?? 'N/A'
            ]);

            // 构造用于前端轮询的缓存键
            $this->debugLog("SUCCESS BRANCH: Constructing cache key for login result");
            $loginResultCacheKey = CacheKey::get('TELEGRAM_LOGIN_RESULT', $hash);
            $this->debugLog("SUCCESS BRANCH: Cache key for login result", ['cache_key' => $loginResultCacheKey]);

            // 准备存储的数据
            $this->debugLog("SUCCESS BRANCH: Preparing login result data");

            // 从 auth_data 中提取 user_id
            $user_id_from_token = null;
            $jwt_token = $authData['auth_data'] ?? '';
            if ($jwt_token) {
                // JWT token 由三部分组成: header.payload.signature
                $parts = explode('.', $jwt_token);
                if (count($parts) >= 2) {
                    $payload_json = base64_decode($parts[1]);
                    $payload = json_decode($payload_json, true);
                    if ($payload && isset($payload['id'])) {
                        $user_id_from_token = $payload['id'];
                        $this->debugLog("SUCCESS BRANCH: Extracted user_id from JWT token", ['user_id' => $user_id_from_token]);
                    } else {
                        $this->debugLog("SUCCESS BRANCH: WARNING - Failed to decode JWT payload or 'id' not found", ['payload' => $payload ?? 'null']);
                    }
                } else {
                    $this->debugLog("SUCCESS BRANCH: WARNING - JWT token format is invalid", ['token_parts' => count($parts)]);
                }
            } else {
                $this->debugLog("SUCCESS BRANCH: WARNING - JWT token is empty");
            }

            $loginResultData = [
                'user_id' => $user_id_from_token,
                'token' => $token,
                'is_admin' => $authData['is_admin'] ?? 0,
                'auth_data' => $authData['auth_data'] ?? '',
                'plain_password' => $plainPassword // 可选，对于前端可能不需要
            ];

            $this->debugLog("SUCCESS BRANCH: Prepared login result data", ['data' => $loginResultData]);

            // 存储到缓存，过期时间可以与 hash 一致或稍长一些，例如 300 秒 (5分钟)
            // 使用 put 方法替换之前的 remember 方法，因为我们有确切的数据
            $this->debugLog("SUCCESS BRANCH: Calling Cache::put");
            Cache::put($loginResultCacheKey, $loginResultData, 300);
            $this->debugLog("SUCCESS BRANCH: Cache::put completed");
            \Log::info("Stored Telegram login result in cache for frontend polling", [
                'cache_key' => $loginResultCacheKey,
                'user_id' => $loginResultData['user_id'],
                'expires_in_seconds' => 300
            ]);

            // 为了验证存储是否成功，立即尝试读取
            $this->debugLog("SUCCESS BRANCH: Calling Cache::get to verify storage");
            $verifyData = Cache::get($loginResultCacheKey);
            $this->debugLog("SUCCESS BRANCH: Cache::get verification completed", [
                'key' => $loginResultCacheKey,
                'data_found' => !is_null($verifyData),
                'data' => $verifyData
            ]);
            \Log::info("VERIFY_CACHE_AFTER_PUT", [
                'data_found' => !is_null($verifyData)
            ]);
            // --- 结束新增 ---

            // 如果用户在 oauthLoginInternal 调用前并不存在，那么 oauthLoginInternal 应该创建了新用户。
            // 我们需要确保新用户的 telegram_id 被正确设置。
            $this->debugLog("SUCCESS BRANCH: Checking if user existed before");
            if (!$userExistedBeforeOAuth) {
                $this->debugLog("SUCCESS BRANCH: New user was created, attempting to bind telegram_id");
                // 重新通过 email 查找新创建的用户，因为 oauthLoginInternal 中创建并保存了它
                // 使用 email 查找是可靠的，因为它是由 tgId 构造的且在 oauthLoginInternal 中用于创建用户
                $newlyCreatedUser = User::where('email', $email)->first();
                $this->debugLog("SUCCESS BRANCH: Looked up newly created user", ['user_found' => !is_null($newlyCreatedUser), 'email' => $email]);

                if ($newlyCreatedUser && !$newlyCreatedUser->telegram_id) {
                    // 新用户已创建，但 telegram_id 未设置，进行绑定
                    $this->debugLog("SUCCESS BRANCH: Binding telegram_id to newly created user", ['user_id' => $newlyCreatedUser->id, 'tg_id' => $tgId, 'email' => $email]);
                    \Log::info("Binding telegram_id to newly created user", ['user_id' => $newlyCreatedUser->id, 'tg_id' => $tgId, 'email' => $email]);
                    $newlyCreatedUser->telegram_id = $tgId;
                    // 标记为「通过 Telegram 注册」：可用 Telegram 登录，且不允许解绑（防止解绑后反复注册）
                    $newlyCreatedUser->telegram_login = 1;
                    if (!$newlyCreatedUser->save()) {
                        // 记录错误，但不中断主流程（用户已成功登录/注册）
                        $this->debugLog("SUCCESS BRANCH ERROR: Failed to save telegram_id for newly created user", ['user_id' => $newlyCreatedUser->id, 'tg_id' => $tgId, 'email' => $email]);
                        \Log::error("Failed to save telegram_id for newly created user", ['user_id' => $newlyCreatedUser->id, 'tg_id' => $tgId, 'email' => $email]);
                        // 可以考虑在这里返回一个特定的警告信息，或者在前端提示用户手动绑定
                        // 但为了保持现有行为，我们仅记录日志
                    } else {
                        $this->debugLog("SUCCESS BRANCH: telegram_id bound successfully to newly created user", ['user_id' => $newlyCreatedUser->id, 'tg_id' => $tgId]);
                        \Log::info("Successfully saved telegram_id for newly created user", ['user_id' => $newlyCreatedUser->id, 'tg_id' => $tgId]);
                    }
                } else if ($newlyCreatedUser && $newlyCreatedUser->telegram_id) {
                    // 理论上不应该发生，除非 oauthLoginInternal 内部或其他地方意外设置了
                    // 但为了健壮性检查一下
                    $this->debugLog("SUCCESS BRANCH WARNING: Newly created user already had telegram_id set", ['user_id' => $newlyCreatedUser->id, 'existing_tg_id' => $newlyCreatedUser->telegram_id, 'tg_id_from_request' => $tgId]);
                    \Log::debug("Newly created user already had telegram_id set (this is unusual but not necessarily an error)", ['user_id' => $newlyCreatedUser->id, 'existing_tg_id' => $newlyCreatedUser->telegram_id, 'tg_id_from_request' => $tgId]);
                } else {
                    // $newlyCreatedUser 为空，这表示 oauthLoginInternal 应该创建了用户但查找失败，属于严重错误
                    $this->debugLog("SUCCESS BRANCH CRITICAL: Could not find newly created user to bind telegram_id", ['email' => $email, 'tg_id' => $tgId]);
                    \Log::critical("Could not find newly created user to bind telegram_id, although oauthLoginInternal reported success", ['email' => $email, 'tg_id' => $tgId]);
                    // 这种情况下，虽然返回了 token，但用户数据可能不一致。
                    // 考虑是否需要返回一个错误，但这可能破坏现有用户体验。
                    // 当前选择记录严重错误日志。
                }
            } else {
                $this->debugLog("SUCCESS BRANCH: User existed before, no need to bind telegram_id");
            }
            // --- 结束关键修复逻辑 ---

            // 返回登录数据
            $this->debugLog("SUCCESS BRANCH: Preparing response to return to Login.php");
            $responseData = [
                'data' => [
                    'token' => $token,
                    'is_admin' => $authData['is_admin'] ?? 0,
                    'auth_data' => $authData['auth_data'] ?? ''
                ]
            ];

            // 如果有明文密码（新注册用户），也添加到响应中
            if ($plainPassword) {
                $responseData['data']['plain_password'] = $plainPassword;
                $this->debugLog("SUCCESS BRANCH: Added plain_password to response");
            }

            $this->debugLog("SUCCESS BRANCH: END - About to return success response", $responseData);
            $response = response()->json($responseData);
            $this->debugLog("SUCCESS BRANCH: END - Response created");
            return $response;
        } else {
            $this->debugLog("FAILURE BRANCH: oauthLoginInternal returned failure");
            $errorMessage = $result['message'] ?? 'Unknown error during Telegram login/register.';
            $this->debugLog("FAILURE BRANCH: Error message", ['error' => $errorMessage]);
            \Log::error("Telegram login/register failed in oauthLoginInternal.", [
                'error' => $errorMessage,
                'tg_id' => $tgId,
                'email' => $email,
                'trace' => debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 5) // 添加调用栈信息
            ]);
            return response()->json(['error' => $errorMessage], 500);
        }
    }

    /**
     * 前端轮询接口，查询 Telegram 登录状态 (为统一 OAuth 流程，放在此控制器)
     * @param Request $request
     * @return \Illuminate\Http\JsonResponse
     */
    public function checkTelegramLogin(Request $request)
    {
        $this->debugLog("checkTelegramLogin START");

        if (config('app.debug')) {
            Log::info("=== DEBUG checkTelegramLogin START ===");
        }

        $this->debugLog("checkTelegramLogin Step 1: Getting code from request");
        $code = $request->input('code'); // 这里的 code 就是前端获取到的 hash 值
        $this->debugLog("checkTelegramLogin Step 1: Got code", ['code' => $code]);
        $this->debugLog("EXACT_CODE_RECEIVED_FROM_FRONTEND", ['code' => $code]);
        if (config('app.debug')) {
            Log::info("EXACT_CODE_RECEIVED_FROM_FRONTEND", ['code' => $code]);
        }

        if (!$code) {
            $this->debugLog("checkTelegramLogin Step 1 ERROR: code is required");
            if (config('app.debug')) {
                Log::warning("Telegram login check failed: code is required");
            }
            return response()->json(['error' => 'code is required'], 400);
        }

        // 使用 hash 构造缓存键来查找登录结果
        $this->debugLog("checkTelegramLogin Step 2: Constructing cache key");
        $cacheKey = CacheKey::get('TELEGRAM_LOGIN_RESULT', $code);
        $this->debugLog("checkTelegramLogin Step 2: Cache key constructed", ['cache_key' => $cacheKey]);
        $this->debugLog("EXACT_CACHE_KEY_FOR_CHECKING", ['cache_key' => $cacheKey]);
        if (config('app.debug')) {
            Log::info("EXACT_CACHE_KEY_FOR_CHECKING", ['cache_key' => $cacheKey]);
        }

        $this->debugLog("checkTelegramLogin Step 3: Calling Cache::get");
        $loginResultData = Cache::get($cacheKey);
        $this->debugLog("checkTelegramLogin Step 3: Cache::get completed", [
            'key' => $cacheKey,
            'data_found' => !is_null($loginResultData),
            'data' => $loginResultData
        ]);
        $this->debugLog("CACHE_GET_RESULT", [
            'key' => $cacheKey,
            'data_found' => !is_null($loginResultData),
            'data' => $loginResultData
        ]);
        if (config('app.debug')) {
            Log::info("CACHE_GET_RESULT", [
                'key' => $cacheKey,
                'data_found' => !is_null($loginResultData),
                'data' => $loginResultData
            ]);
        }

        if (!$loginResultData) {
            // 如果缓存中没有找到，说明：
            // 1. 用户还没完成 Telegram 登录流程
            // 2. hash 已过期或无效
            // 3. 登录已成功并且结果已被取走（因为取走后会删除）
            $this->debugLog("checkTelegramLogin Step 3: Login result not found in cache, returning pending", ['cache_key' => $cacheKey]);
            if (config('app.debug')) {
                Log::info("Login result not found in cache, returning pending", ['cache_key' => $cacheKey]);
            }
            return response()->json(['status' => 'pending']);
        }

        // 找到登录结果
        // 验证用户是否存在且未被封禁
        $this->debugLog("checkTelegramLogin Step 4: Found login result, checking user");
        $userId = $loginResultData['user_id'] ?? null;
        if (!$userId) {
            // 数据不完整
            $this->debugLog("checkTelegramLogin Step 4 ERROR: Telegram login result data is missing user_id", ['cache_key' => $cacheKey, 'data' => $loginResultData]);
            if (config('app.debug')) {
                Log::warning("Telegram login result data is missing user_id", ['cache_key' => $cacheKey, 'data' => $loginResultData]);
            }
            Cache::forget($cacheKey); // 清除不完整的数据
            return response()->json(['error' => 'Login result data is invalid'], 500);
        }

        $this->debugLog("checkTelegramLogin Step 4: Looking up user", ['user_id' => $userId]);
        $user = User::find($userId);
        if (!$user || $user->banned) {
            $this->debugLog("checkTelegramLogin Step 4 ERROR: User not found or banned", [
                'user_id' => $userId,
                'banned' => $user->banned ?? 'N/A'
            ]);
            if (config('app.debug')) {
                Log::warning("User not found or banned when checking Telegram login result", [
                    'user_id' => $userId,
                    'banned' => $user->banned ?? 'N/A'
                ]);
            }
            Cache::forget($cacheKey); // 清除无效的登录结果
            return response()->json(['error' => 'User not found or banned'], 403);
        }

        // 登录结果有效，返回给前端
        // 注意：返回的数据结构应与 passport/auth/login 接口保持一致或兼容
        $this->debugLog("checkTelegramLogin Step 5: Preparing response data");
        $responseData = [
            'token' => $loginResultData['token'],
            'is_admin' => $loginResultData['is_admin'],
            'auth_data' => $loginResultData['auth_data'],
            // 注意：不要返回 plain_password 给前端，这有安全风险
        ];

        // 删除已使用的缓存条目，防止重复使用
        $this->debugLog("checkTelegramLogin Step 6: Removing cache entry", ['cache_key' => $cacheKey]);
        Cache::forget($cacheKey);
        if (config('app.debug')) {
            Log::info("Telegram login result retrieved and cache cleared", [
                'user_id' => $userId,
                'cache_key' => $cacheKey
            ]);
        }

        $this->debugLog("checkTelegramLogin END: Returning success", ['user_id' => $userId]);
        return response()->json([
            'status' => 'success',
            'data' => $responseData,
        ]);
    }

    /**
     * 专门用于调试 handleTelegramBotCallback 的日志记录方法
     * 使用 error_log 确保即使在 Laravel 日志系统出问题时也能记录
     */
    private function debugLog($message, $data = []) {
        // 只有在 APP_DEBUG 为 true 时才生成日志
        if (!config('app.debug')) {
            return;
        }

        $log_prefix = "[" . date('Y-m-d H:i:s') . "] [handleTelegramBotCallback] ";
        $log_message = $log_prefix . $message;
        if (!empty($data)) {
            $log_message .= " | Data: " . json_encode($data, JSON_UNESCAPED_UNICODE);
        }
        $log_message .= PHP_EOL;
        error_log($log_message, 3, storage_path('logs/debug.log'));
        flush();
    }

}
