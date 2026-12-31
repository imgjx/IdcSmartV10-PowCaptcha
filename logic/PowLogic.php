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
        # 种子同步：后台 challenge_secret 变化时自动覆盖 JS 文件
        (new PowService())->syncSecret();
        $css = $this->asset('static/pow.css');
        $js  = $this->asset('static/pow.js');

        $scriptName = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '';
        $root = rtrim(str_replace('/index.php', '', $scriptName), '/');

        $clientConfig = array(
            'challengeUrl' => $root . '/captcha/pow/index/challenge',
            'telemetryUrl' => $root . '/captcha/pow/index/telemetry',
            'verifyUrl'    => $root . '/captcha/pow/index/confirm',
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

        # 种子兜底注入（混淆后的 pow.js 也能从这里取到种子），与 pow.seed.js 内容一致
        $seedJson = json_encode(
            (string)$config['challenge_secret'],
            JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
        );
        $seedJs = 'window.POW_SEED=' . $seedJson . ';';

        # 卡片颜色自定义：校验合法颜色值后以 CSS 变量注入
        $vars = $this->cardVars($config);

        $html = '<style id="pow-captcha-style">' . $css . '</style>'
            . ($vars !== '' ? '<style id="pow-captcha-card-vars">.pow-verify-box{' . $vars . '}</style>' : '')
            . '<div class="pow-captcha-root" data-pow-admin="' . ($is_admin ? '1' : '0') . '">'
            . $box
            . $adminButtons
            . '</div>'
            . '<script>window.PowConfig = ' . $clientConfigJson . ';</script>'
            . '<script>' . $seedJs . '</script>'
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

    /**
     * 校验后台配置的卡片颜色并生成 CSS 变量串（非法值直接忽略，保持默认外观）
     */
    private function cardVars($config)
    {
        $map = array(
            'card_bg'     => '--pow-bg',
            'card_border' => '--pow-border',
            'card_text'   => '--pow-text',
            'card_label'  => '--pow-label',
            'card_accent' => '--pow-accent',
        );
        $parts = array();
        foreach ($map as $key => $var) {
            $color = isset($config[$key]) ? trim((string)$config[$key]) : '';
            if ($color === '' || !$this->isColor($color)) {
                continue;
            }
            $parts[] = $var . ':' . $color;
        }
        return implode(';', $parts);
    }

    private function isColor($color)
    {
        if (preg_match('/^#[0-9a-fA-F]{3,8}$/', $color)) {
            return true;
        }
        if (preg_match('/^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*(,\s*(0|1|0?\.\d+)\s*)?\)$/', $color)) {
            return true;
        }
        return false;
    }
}
