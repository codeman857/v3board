<?php

namespace App\Payments;

class EPay {
    private $config;
    public function __construct($config)
    {
        $this->config = $config;
    }

    public function form()
    {
        return [
            'url' => [
                'label' => 'URL',
                'description' => '',
                'type' => 'input',
            ],
            'pid' => [
                'label' => 'PID',
                'description' => '',
                'type' => 'input',
            ],
            'key' => [
                'label' => 'KEY',
                'description' => '',
                'type' => 'input',
            ],
            'type' => [
                'label' => 'TYPE',
                'description' => '支付类型，如: alipay, wxpay, qqpay',
                'type' => 'input',
            ]
        ];
    }

    public function pay($order)
    {
        // Referer 参与签名，去掉查询串后只接受纯 URL（不含 & = 等），否则可被注入伪造回调签名
        $referer = (string) strtok((string) request()->header('Referer'), '?#');
        $returnUrl = preg_match('#^https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9._\-/]*)?$#D', $referer)
            ? $referer . '#/payment/?trade_no=' . $order['trade_no']
            : $order['return_url'];
        $params = [
            'money' => $order['total_amount'] / 100,
            'name' => $order['trade_no'],
            'notify_url' => $order['notify_url'],
            'return_url' => $returnUrl,
            'out_trade_no' => $order['trade_no'],
            'pid' => $this->config['pid']
        ];
        if (!empty($this->config['type'])) {
            $params['type'] = $this->config['type'];
        }
        ksort($params);
        reset($params);
        $str = stripslashes(urldecode(http_build_query($params))) . $this->config['key'];
        $params['sign'] = md5($str);
        $params['sign_type'] = 'MD5';
        return [
            'type' => 1, // 0:qrcode 1:url
            'data' => $this->config['url'] . '/submit.php?' . http_build_query($params)
        ];
    }

    public function notify($params)
    {
        // 未配置密钥时签名人人可算，直接拒绝
        if (empty($this->config['key']) || !is_array($params)) return false;
        // 键名里带 & 或 = 的参数是在把多个字段折叠成一个来凑签名串，真实回调不会出现
        foreach (array_keys($params) as $name) {
            if (strpbrk((string) $name, '&=') !== false) return false;
        }
        // 真实回调不带 return_url，pid 必为本商户；拒绝由下单签名拼出来的伪造回调
        if (isset($params['return_url'])) return false;
        if (isset($params['pid']) && (string) $params['pid'] !== (string) $this->config['pid']) return false;
        $sign = $params['sign'];
        unset($params['sign']);
        unset($params['sign_type']);
        ksort($params);
        reset($params);
        $str = stripslashes(urldecode(http_build_query($params))) . $this->config['key'];
        $generateSignature = md5($str);
        if (!hash_equals($generateSignature, $sign)) {
            return false;
        }

        // 强制要求交易状态为成功，避免未支付/处理中状态被误入账
        $tradeStatus = $params['trade_status'] ?? '';
        if ($tradeStatus !== 'TRADE_SUCCESS') {
            return('fail');
        }

        return [
            'trade_no' => $params['out_trade_no'],
            'callback_no' => $params['trade_no'],
            // 实付金额（分），供回调入口与订单金额核对
            'amount' => is_numeric($params['money'] ?? null) ? (int) round($params['money'] * 100) : null
        ];
    }
}
