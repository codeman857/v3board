<?php

namespace App\Services;

use App\Utils\CacheKey;
use App\Utils\Helper;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Http\Request;

class AuthService
{
    private $user;

    public function __construct(User $user)
    {
        $this->user = $user;
    }

    public function generateAuthData(Request $request)
    {
        $guid = Helper::guid();
        $authData = JWT::encode([
            'id' => $this->user->id,
            'session' => $guid,
        ], config('app.key'), 'HS256');
        
        // 检查是否是 Telegram 登录（通过请求头判断）
        $isTelegramLogin = $request->header('X-Telegram-Login') === 'true';
        
        self::addSession($this->user->id, $guid, [
            'ip' => $isTelegramLogin ? 'Telegram登录' : ($request->ip() ?: '未知IP'),
            'login_at' => time(),
            'ua' => $request->userAgent() ?: ($isTelegramLogin ? 'Telegram Bot' : '未知设备'),
            'auth_data' => $authData
        ]);
        return [
            'token' => $this->user->token,
            'is_admin' => $this->user->is_admin,
            'auth_data' => $authData
        ];
    }

    public static function decryptAuthData($jwt)
    {
        try {
            if (!is_string($jwt) || $jwt === '') {
                return false;
            }
            // 缓存键加前缀：避免把请求里的鉴权串直接当缓存键，读到其他用途的缓存数据
            $cacheKey = 'AUTH_DATA_' . $jwt;
            $cached = Cache::get($cacheKey);
            if (is_array($cached) && isset($cached['id'], $cached['session'])) {
                // 每次请求都复核会话仍然存在，踢下线/封禁立即生效
                if (!self::checkSession($cached['id'], $cached['session'])) {
                    Cache::forget($cacheKey);
                    return false;
                }
                unset($cached['session']);
                return $cached;
            }
            $data = (array)JWT::decode($jwt, new Key(config('app.key'), 'HS256'));
            if (!self::checkSession($data['id'], $data['session'])) return false;
            $user = User::select([
                'id',
                'email',
                'is_admin',
                'is_staff'
            ])
                ->find($data['id']);
            if (!$user) return false;
            Cache::put($cacheKey, $user->toArray() + ['session' => $data['session']], 3600);
            return $user->toArray();
        } catch (\Exception $e) {
            return false;
        }
    }

    private static function checkSession($userId, $session)
    {
        $sessions = (array)Cache::get(CacheKey::get("USER_SESSIONS", $userId)) ?? [];
        if (!in_array($session, array_keys($sessions))) return false;
        return true;
    }

    private static function addSession($userId, $guid, $meta)
    {
        $cacheKey = CacheKey::get("USER_SESSIONS", $userId);
        $sessions = (array)Cache::get($cacheKey, []);
        $sessions[$guid] = $meta;
        if (!Cache::put(
            $cacheKey,
            $sessions
        )) return false;
        return true;
    }

    public function getSessions()
    {
        return (array)Cache::get(CacheKey::get("USER_SESSIONS", $this->user->id), []);
    }

    public function removeSession($sessionId)
    {
        $cacheKey = CacheKey::get("USER_SESSIONS", $this->user->id);
        $sessions = (array)Cache::get($cacheKey, []);
        unset($sessions[$sessionId]);
        if (!Cache::put(
            $cacheKey,
            $sessions
        )) return false;
        return true;
    }

    public function removeAllSession()
    {
        $cacheKey = CacheKey::get("USER_SESSIONS", $this->user->id);
        $sessions = (array)Cache::get($cacheKey, []);
        foreach ($sessions as $guid => $meta) {
            if (isset($meta['auth_data'])) {
                Cache::forget('AUTH_DATA_' . $meta['auth_data']);
            }
        }
        return Cache::forget($cacheKey);
    }
}
