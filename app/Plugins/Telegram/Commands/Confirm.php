<?php

namespace App\Plugins\Telegram\Commands;

use App\Plugins\Telegram\Telegram;
use App\Utils\CacheKey;
use Illuminate\Support\Facades\Cache;

class Confirm extends Telegram {
    public $command = '/confirm';
    public $description = '确认网站登录请求';

    public function handle($message, $match = []) {
        if (!$message->is_private) return;

        // 取出并清除待确认的登录码，一次确认只能用一次
        $hash = Cache::pull(CacheKey::get('TELEGRAM_LOGIN_CONFIRM', $message->chat_id));
        if (!$hash) {
            $this->telegramService->sendReply($message, "没有待确认的登录请求，或已超时。请回到网站重新获取登录码。");
            return;
        }

        (new Login())->proceed($message, $hash);
    }
}
