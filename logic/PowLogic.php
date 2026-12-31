<?php
namespace captcha\pow\logic;

use captcha\pow\Pow;

/**
 * @desc 前台/后台验证码输出与系统验证入口
 */
class PowLogic
{
    public function describe($is_admin = false)
    {
        $config = (new Pow())->Config();
        $css = $this->asset('static/pow.css');
        $js  = $this->asset('static/pow.js');

        $scriptName = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '';
        $root = rtrim(str_replace('/index.php', '', $scriptName), '/');

        $clientConfig = array(
            'challengeUrl' => $root . '/captcha/pow/index/challenge',
            'telemetryUrl' => $root . '/captcha/pow/index/telemetry',
            'admin'        => (bool)$is_admin,
            'difficulty'   => max(3, min(6, intval($config['difficulty']))),
        );
        $clientConfigJson = json_encode(
            $clientConfig,
            JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
        );

        # 与 www.1tg.click 登录页验证框 1:1 的 HTML 结构
        $box = '<div class="pow-verify-box" data-state="checking" role="status" aria-live="polite">'
            . '<span class="pow-ind" aria-hidden="true"><span class="pow-ring"></span>'
            . '<svg class="pow-tick" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span>'
            . '<span class="pow-body"><span class="pow-line"><b class="pow-label">正在验证</b>'
            . '<span class="pow-dots" aria-hidden="true"><i></i><i></i><i></i></span></span></span>'
            . '<span class="pow-progress" aria-hidden="true"><i></i></span>'
            . '</div>';

        $adminButtons = '';
        if ($is_admin) {
            $adminButtons = '<div style="display:flex;gap:8px;margin-top:8px">'
                . '<button type="button" class="pow-captcha-test-btn" style="width:100%;max-width:400px;height:40px;background:#E7E7E7;border:1px solid #DCDCDC;border-radius:3px;cursor:pointer;color:#000000" id="PowBtn">立即验证</button>'
                . '<button type="button" class="pow-captcha-test-btn" style="width:100%;max-width:400px;height:40px;border:1px solid #DCDCDC;border-radius:3px;cursor:pointer;background:#BCEBDC;color:#00A870;display:none" id="PowBtnSuccess">✔验证成功</button>'
                . '</div>';
        }

        $html = '<style id="pow-captcha-style">' . $css . '</style>'
            . '<div class="pow-captcha-root" data-pow-admin="' . ($is_admin ? '1' : '0') . '">'
            . $box
            . $adminButtons
            . '</div>'
            . '<script>window.PowConfig = ' . $clientConfigJson . ';</script>'
            . '<script>' . $js . '</script>';

        return $html;
    }

    public function verify($param)
    {
        $service = new PowService();
        return $service->check(is_array($param) ? $param : array());
    }

    private function asset($relative)
    {
        $file = dirname(__DIR__) . '/' . $relative;
        return is_file($file) ? file_get_contents($file) : '';
    }
}
