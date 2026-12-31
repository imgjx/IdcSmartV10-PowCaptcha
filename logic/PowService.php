<?php
namespace captcha\pow\logic;

use captcha\pow\Pow;
use think\facade\Cache;

/**
 * @desc 内置 PoW 挑战签发 / 浏览器环境检查 / 票据核验
 */
class PowService
{
    const CACHE_PREFIX = 'pow_c_';
    const RATE_PREFIX  = 'pow_rate_';

    /**
     * 签发 PoW 挑战
     * 返回结构与 1tg.click /pow/challenge 保持一致，并附带 ticket
     */
    public function issue()
    {
        $cfg = $this->config();
        $ip  = $this->remoteIp();

        # 单 IP 频率限制（使用 REMOTE_ADDR，避免伪造 X-Forwarded-For 绕过）
        $limit = max(0, min(300, intval($cfg['rate_limit'])));
        if ($limit > 0) {
            $rateKey = self::RATE_PREFIX . md5($ip);
            $count   = intval(Cache::get($rateKey, 0));
            if ($count >= $limit) {
                return array('status' => 400, 'msg' => '请求过于频繁，请稍后再试');
            }
            Cache::set($rateKey, $count + 1, 60);
        }

        $difficulty = max(3, min(6, intval($cfg['difficulty'])));
        $ttl        = max(60, min(900, intval($cfg['challenge_ttl'])));
        $ticket     = bin2hex(random_bytes(16));
        $salt       = bin2hex(random_bytes(16));
        $prefix     = str_repeat('0', $difficulty);
        $now        = time();
        $ua         = $this->server('HTTP_USER_AGENT', '');

        $challenge = array(
            'ticket'     => $ticket,
            'salt'       => $salt,
            'prefix'     => $prefix,
            'difficulty' => $difficulty,
            'issued_at'  => $now,
            'expires_at' => $now + $ttl,
            'ua_hash'    => md5($ua),
            'ip_hash'    => md5($ip),
            'env_passed' => 0,
            'env_score'  => 0,
            'env_flags'  => array(),
            'used'       => 0,
        );

        Cache::set(self::CACHE_PREFIX . $ticket, $challenge, $ttl);

        return array(
            'status' => 200,
            'msg'    => 'ok',
            'data'   => array(
                'ticket'     => $ticket,
                'challenge'  => $salt,
                'difficulty' => $difficulty,
                'prefix'     => $prefix,
                'algorithm'  => 'SHA-256',
                'expires_in' => $ttl,
            ),
        );
    }

    /**
     * 接收前端上报的浏览器环境特征并评分
     */
    public function report()
    {
        $cfg = $this->config();
        $input = $this->input();
        $ticket = isset($input['ticket']) ? trim((string)$input['ticket']) : '';
        $env    = (isset($input['env']) && is_array($input['env'])) ? $input['env'] : array();
        $elapsed = isset($input['elapsed']) ? intval($input['elapsed']) : 0;
        $elapsed = max(0, min(120000, $elapsed));

        $challenge = $this->load($ticket);
        if (!$challenge) {
            return array('status' => 400, 'msg' => '验证已过期，请重试');
        }
        if (!empty($challenge['used'])) {
            return array('status' => 400, 'msg' => '挑战已使用，请重试');
        }

        $evaluation = $this->evaluateEnv($env, $challenge, $elapsed, $cfg);
        if (!$evaluation['passed']) {
            # 环境检查不通过，直接作废该挑战
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array(
                'status' => 400,
                'msg'    => '浏览器环境校验未通过，请更换浏览器或关闭自动化插件后重试',
                'data'   => array(
                    'score' => $evaluation['score'],
                    'flags' => $evaluation['flags'],
                ),
            );
        }

        $challenge['env_passed']  = 1;
        $challenge['env_score']   = $evaluation['score'];
        $challenge['env_flags']   = $evaluation['flags'];
        $challenge['solve_time']  = $elapsed;
        $remain = max(1, intval($challenge['expires_at']) - time());
        Cache::set(self::CACHE_PREFIX . $ticket, $challenge, $remain);

        return array(
            'status' => 200,
            'msg'    => 'ok',
            'data'   => array(
                'score'  => $evaluation['score'],
                'passed' => true,
            ),
        );
    }

    /**
     * 系统回调的核心核验
     * $param['captcha'] = PoW nonce, $param['token'] = ticket
     */
    public function check($param)
    {
        $ticket = isset($param['token']) ? trim((string)$param['token']) : '';
        $nonce  = isset($param['captcha']) ? trim((string)$param['captcha']) : '';

        if (!preg_match('/^[a-f0-9]{32}$/', $ticket) || !preg_match('/^\d{1,20}$/', $nonce)) {
            return array('status' => 400, 'msg' => '验证失败，请重新验证');
        }

        $cfg = $this->config();
        $challenge = $this->load($ticket);
        if (!$challenge) {
            return array('status' => 400, 'msg' => '验证已过期，请重新验证');
        }
        if (!empty($challenge['used'])) {
            return array('status' => 400, 'msg' => '验证票据已使用，请重新验证');
        }
        if (empty($challenge['env_passed'])) {
            return array('status' => 400, 'msg' => '未完成环境检查，请重新验证');
        }
        if (time() > intval($challenge['expires_at'])) {
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '验证已过期，请重新验证');
        }
        if (!empty($cfg['bind_ua']) && !hash_equals((string)$challenge['ua_hash'], md5($this->server('HTTP_USER_AGENT', '')))) {
            return array('status' => 400, 'msg' => '浏览器环境发生变化，请重新验证');
        }
        if (!empty($cfg['bind_ip']) && !hash_equals((string)$challenge['ip_hash'], md5($this->clientIp()))) {
            return array('status' => 400, 'msg' => '网络环境发生变化，请重新验证');
        }

        $minSolve = max(0, min(5000, intval($cfg['min_solve_ms'])));
        if ($minSolve > 0 && isset($challenge['solve_time']) && intval($challenge['solve_time']) < $minSolve) {
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '验证耗时异常，请重试');
        }

        $prefix = (string)$challenge['prefix'];
        $digest = hash('sha256', (string)$challenge['salt'] . ':' . $nonce);
        if (!hash_equals($prefix, substr($digest, 0, strlen($prefix)))) {
            return array('status' => 400, 'msg' => '工作量证明校验失败');
        }

        # 一次性票据：先作废再返回
        Cache::delete(self::CACHE_PREFIX . $ticket);
        return array('status' => 200, 'msg' => '验证成功');
    }

    /**
     * 浏览器环境风险评分（0~100，越低越可信）
     */
    private function evaluateEnv($env, $challenge, $elapsed, $cfg)
    {
        $flags = array();
        $score = 0;
        $strict = !empty($cfg['env_strict']);
        $ua = $this->server('HTTP_USER_AGENT', '');
        $envUa = isset($env['ua']) ? (string)$env['ua'] : '';

        $add = function ($points, $flag) use (&$score, &$flags) {
            $score += $points;
            $flags[] = $flag;
        };

        # 服务端可观测特征：机器人 UA / UA 不一致
        if ($this->isBotUa($ua)) {
            $add(100, 'bot_ua');
        }
        if (!empty($cfg['bind_ua']) && ($envUa === '' || !hash_equals((string)$challenge['ua_hash'], md5($envUa)))) {
            $add(100, 'ua_mismatch');
        }
        if ($ua === '') {
            $add(40, 'no_server_ua');
        }
        if ($this->server('HTTP_ACCEPT_LANGUAGE', '') === '') {
            $add(12, 'no_accept_language');
        }

        # 自动化标识
        if (!empty($env['webdriver'])) {
            $add($strict ? 100 : 30, 'webdriver');
        }
        if (!empty($env['automation']) && is_array($env['automation'])) {
            foreach ($env['automation'] as $flag) {
                $flag = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)$flag);
                if ($flag !== '') {
                    $add($strict ? 100 : 30, 'automation:' . $flag);
                }
            }
        }

        # 真实浏览器能力特征（缺失越多，风险越高）
        if (!isset($env['screen']) || !is_string($env['screen']) || $env['screen'] === '') {
            $add(25, 'no_screen');
        }
        if (empty($env['timezone'])) {
            $add(15, 'no_timezone');
        }
        if (empty($env['languages']) || !is_array($env['languages'])) {
            $add(12, 'no_languages');
        }
        if (empty($env['canvas']) || !is_string($env['canvas'])) {
            $add(22, 'no_canvas');
        }
        if (empty($env['webgl']) || !is_string($env['webgl'])) {
            $add(12, 'no_webgl');
        }
        $renderer = isset($env['webglRenderer']) ? (string)$env['webglRenderer'] : '';
        if ($renderer !== '' && preg_match('/swiftshader|llvmpipe|software|mesa offscreen|basic render|microsoft basic/i', $renderer)) {
            $add(40, 'software_webgl');
        }
        if (empty($env['plugins']) && stripos($ua, 'Chrome') !== false && stripos($ua, 'Edg/') === false) {
            $add(12, 'no_plugins');
        }
        if (isset($env['cores']) && intval($env['cores']) <= 1) {
            $add(10, 'low_cores');
        }
        if (isset($env['dpr']) && floatval($env['dpr']) <= 0) {
            $add(10, 'bad_dpr');
        }
        if (empty($env['cookies'])) {
            $add(15, 'no_cookies');
        }
        if (empty($env['storage'])) {
            $add(10, 'no_storage');
        }
        if (isset($env['visibility']) && $env['visibility'] !== 'visible') {
            $add(12, 'hidden_page');
        }
        if ($elapsed > 0 && $elapsed < 15 && intval($cfg['difficulty']) >= 4) {
            $add(20, 'too_fast');
        }

        $score = min(100, $score);
        $hardFail = $strict && (
            in_array('bot_ua', $flags, true)
            || in_array('webdriver', $flags, true)
            || in_array('ua_mismatch', $flags, true)
        );
        foreach ($flags as $flag) {
            if (strpos($flag, 'automation:') === 0) {
                $hardFail = true;
                break;
            }
        }

        $threshold = max(0, min(100, intval($cfg['env_threshold'])));
        return array(
            'score'  => $score,
            'flags'  => array_values(array_unique($flags)),
            'passed' => !$hardFail && $score < $threshold,
        );
    }

    private function isBotUa($ua)
    {
        return (bool)preg_match(
            '/headlesschrome|phantomjs|slimerjs|nightmare|selenium|puppeteer|playwright|'
            . 'python-requests|curl\/|wget\/|go-http-client|libwww-perl|java\/|okhttp|'
            . 'axios|node-fetch|undici|httpie|postmanruntime|scrapy|mechanize|lwp::simple/i',
            (string)$ua
        );
    }

    private function load($ticket)
    {
        if (!preg_match('/^[a-f0-9]{32}$/', (string)$ticket)) {
            return null;
        }
        $data = Cache::get(self::CACHE_PREFIX . $ticket);
        return (is_array($data) && isset($data['salt'])) ? $data : null;
    }

    private function config()
    {
        return (new Pow())->Config();
    }

    private function input()
    {
        $raw = $this->server('HTTP_RAW_POST_DATA', '');
        if ($raw === '') {
            $raw = file_get_contents('php://input');
        }
        if (is_string($raw) && $raw !== '') {
            $json = json_decode($raw, true);
            if (is_array($json)) {
                return $json;
            }
        }
        return isset($_POST) && is_array($_POST) ? $_POST : array();
    }

    private function server($key, $default = '')
    {
        return isset($_SERVER[$key]) ? $_SERVER[$key] : $default;
    }

    # 用于 bind_ip 校验，与魔方系统取 IP 方式一致（CDN 环境需按文档配置真实 IP 头）
    private function clientIp()
    {
        if (function_exists('get_client_ip')) {
            return (string)get_client_ip(0, true);
        }
        return $this->remoteIp();
    }

    # 用于频率限制，不可由请求头伪造
    private function remoteIp()
    {
        return (string)$this->server('REMOTE_ADDR', '');
    }
}
