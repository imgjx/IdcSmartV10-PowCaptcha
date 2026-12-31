<?php
namespace captcha\pow\logic;

use captcha\pow\Pow;
use think\facade\Cache;

/**
 * @desc 内置 PoW 挑战签发（含动态难度）/ 浏览器环境检查 / 种子同步 / 票据核验
 */
class PowService
{
    const CACHE_PREFIX = 'pow_c_';
    const RATE_PREFIX  = 'pow_rate_';
    const DYN_PREFIX   = 'pow_dyn_';
    const BUMP_PREFIX  = 'pow_bump_';
    const PASS_PREFIX  = 'pow_pass_';

    /**
     * 签发 PoW 挑战（含按 IP 的动态难度调整）
     */
    public function issue()
    {
        $cfg = $this->config();
        $ip  = $this->remoteIp();

        # 单 IP 每分钟硬限制（REMOTE_ADDR，不可由请求头伪造）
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
        $difficulty = $this->dynamicDifficulty($difficulty, $ip, $cfg);
        # 本地反调试自检发现问题的客户端：下一次下发自动加难度（每次本地失败 +1，10 分钟内有效）
        $bump = intval(Cache::get(self::BUMP_PREFIX . md5($ip), 0));
        if ($bump > 0) {
            $max = max($difficulty, max(3, min(6, intval($cfg['dynamic_max']))));
            $difficulty = min($max, $difficulty + $bump);
        }

        $ttl        = max(60, min(900, intval($cfg['challenge_ttl'])));
        $ticket     = bin2hex(random_bytes(16));
        $salt       = bin2hex(random_bytes(16));
        $prefix     = str_repeat('0', $difficulty);
        $now        = time();
        $ua         = $this->server('HTTP_USER_AGENT', '');
        $seedHash   = md5((string)$cfg['challenge_secret']);

        $challenge = array(
            'ticket'     => $ticket,
            'salt'       => $salt,
            'prefix'     => $prefix,
            'difficulty' => $difficulty,
            'seed_hash'  => $seedHash,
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
     * 动态难度：同一 IP 在统计窗口内请求次数越多，难度越高
     * 难度 = min(dynamic_max, 基础难度 + floor(窗口内已请求次数 / dynamic_limit))
     */
    private function dynamicDifficulty($difficulty, $ip, $cfg)
    {
        if (empty($cfg['dynamic_difficulty'])) {
            return $difficulty;
        }
        $base   = max(3, min(6, intval($cfg['difficulty'])));
        $window = max(60, min(86400, intval($cfg['dynamic_window'])));
        $limit  = max(1, min(1000, intval($cfg['dynamic_limit'])));
        $max    = max($base, min(6, intval($cfg['dynamic_max'])));
        $key    = self::DYN_PREFIX . md5($ip);
        $count  = intval(Cache::get($key, 0));
        Cache::set($key, $count + 1, $window);
        $steps = intdiv($count, $limit);
        return min($max, $base + $steps);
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

        # 本地反调试自检发现问题：立刻作废票据、提升该 IP 下一次下发难度，并要求本地显示验证失败
        $localFail = (isset($input['local_fail']) && is_array($input['local_fail'])) ? $input['local_fail'] : array();
        $localFail = array_values(array_filter(array_map(function ($f) {
            return preg_replace('/[^a-zA-Z0-9_-]/', '', (string)$f);
        }, $localFail), function ($f) { return $f !== ''; }));
        if (!empty($localFail)) {
            $ip = $this->remoteIp();
            $bumpKey = self::BUMP_PREFIX . md5($ip);
            $bump = intval(Cache::get($bumpKey, 0));
            Cache::set($bumpKey, min(3, $bump + 1), 600);
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array(
                'status' => 400,
                'msg'    => '本地环境自检异常，已记录并提升下次验证难度',
                'data'   => array(
                    'score'      => 100,
                    'flags'      => $localFail,
                    'passed'     => false,
                    'local_fail' => true,
                ),
            );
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
     * 异步确认接口：前端求解完成后调用，服务端完整复核 PoW + 环境，
     * 通过后签发真实通过凭证 pass_token（缓存到 pow_pass_{ticket}），
     * 前端只有在拿到该凭证后才显示「验证通过」。
     */
    public function confirm($input)
    {
        $cfg = $this->config();
        $ticket = isset($input['ticket']) ? trim((string)$input['ticket']) : '';
        $nonce  = isset($input['nonce']) ? trim((string)$input['nonce']) : '';

        if (!preg_match('/^[a-f0-9]{32}$/', $ticket) || !preg_match('/^\d{1,20}$/', $nonce)) {
            return array('status' => 400, 'msg' => '参数错误，请重新验证');
        }

        $challenge = $this->load($ticket);
        if (!$challenge) {
            return array('status' => 400, 'msg' => '验证已过期，请重新验证');
        }
        if (time() > intval($challenge['expires_at'])) {
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '验证已过期，请重新验证');
        }
        if (empty($challenge['env_passed'])) {
            return array('status' => 400, 'msg' => '未完成环境检查，请重新验证');
        }
        # 最短求解耗时：拦截本地高速脚本秒解
        $minSolve = max(0, min(5000, intval($cfg['min_solve_ms'])));
        if ($minSolve > 0 && isset($challenge['solve_time']) && intval($challenge['solve_time']) < $minSolve) {
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '验证耗时异常，请重新验证');
        }
        # 种子一致性
        if (!hash_equals((string)$challenge['seed_hash'], md5((string)$cfg['challenge_secret']))) {
            return array('status' => 400, 'msg' => '验证密钥已变更，请重新验证');
        }
        if (!empty($cfg['bind_ua']) && !hash_equals((string)$challenge['ua_hash'], md5($this->server('HTTP_USER_AGENT', '')))) {
            return array('status' => 400, 'msg' => '浏览器环境发生变化，请重新验证');
        }
        if (!empty($cfg['bind_ip']) && !hash_equals((string)$challenge['ip_hash'], md5($this->clientIp()))) {
            return array('status' => 400, 'msg' => '网络环境发生变化，请重新验证');
        }
        # PoW 复核：服务端重新计算哈希前缀
        $prefix = (string)$challenge['prefix'];
        $digest = hash('sha256', (string)$cfg['challenge_secret'] . (string)$challenge['salt'] . ':' . $nonce);
        if (!hash_equals($prefix, substr($digest, 0, strlen($prefix)))) {
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '工作量证明校验失败，请重新验证');
        }

        # 签发一次性通过凭证（不消耗挑战本身，最终提交时核销）
        $passToken = hash_hmac('sha256', $ticket . '|' . $nonce . '|' . microtime(true), (string)$cfg['challenge_secret']);
        $remain = max(30, min(300, intval($challenge['expires_at']) - time()));
        Cache::set(self::PASS_PREFIX . $ticket, array(
            'nonce'      => $nonce,
            'pass_token' => $passToken,
            'expires_at' => time() + $remain,
        ), $remain);

        return array(
            'status' => 200,
            'msg'    => 'ok',
            'data'   => array(
                'passed'     => true,
                'pass_token' => $passToken,
                'expires_in' => $remain,
            ),
        );
    }

    /**
     * 系统回调的核心核验（异步模式）
     * $param['captcha'] = PoW nonce, $param['token'] = ticket
     * 仅当 confirm() 已签发通过凭证且 nonce 与凭证一致时才放行
     */
    public function check($param)
    {
        $ticket = isset($param['token']) ? trim((string)$param['token']) : '';
        $nonce  = isset($param['captcha']) ? trim((string)$param['captcha']) : '';

        if (!preg_match('/^[a-f0-9]{32}$/', $ticket) || !preg_match('/^\d{1,20}$/', $nonce)) {
            return array('status' => 400, 'msg' => '验证失败，请重新验证');
        }

        # 必须先通过服务端异步确认并拿到真实凭证
        $pass = Cache::get(self::PASS_PREFIX . $ticket);
        if (!is_array($pass) || empty($pass['pass_token'])) {
            return array('status' => 400, 'msg' => '验证凭证不存在，请重新验证');
        }
        if (time() > intval($pass['expires_at'])) {
            Cache::delete(self::PASS_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '验证已过期，请重新验证');
        }
        if (!hash_equals((string)$pass['nonce'], $nonce)) {
            return array('status' => 400, 'msg' => '验证凭证不匹配，请重新验证');
        }

        $cfg = $this->config();
        $challenge = $this->load($ticket);
        if (!$challenge) {
            Cache::delete(self::PASS_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '验证已过期，请重新验证');
        }
        if (empty($challenge['env_passed'])) {
            Cache::delete(self::PASS_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '未完成环境检查，请重新验证');
        }
        if (time() > intval($challenge['expires_at'])) {
            Cache::delete(self::PASS_PREFIX . $ticket);
            Cache::delete(self::CACHE_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '验证已过期，请重新验证');
        }
        if (!empty($cfg['bind_ua']) && !hash_equals((string)$challenge['ua_hash'], md5($this->server('HTTP_USER_AGENT', '')))) {
            Cache::delete(self::PASS_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '浏览器环境发生变化，请重新验证');
        }
        if (!empty($cfg['bind_ip']) && !hash_equals((string)$challenge['ip_hash'], md5($this->clientIp()))) {
            Cache::delete(self::PASS_PREFIX . $ticket);
            return array('status' => 400, 'msg' => '网络环境发生变化，请重新验证');
        }

        # 一次性核销：先作废凭证与票据再返回
        Cache::delete(self::PASS_PREFIX . $ticket);
        Cache::delete(self::CACHE_PREFIX . $ticket);
        return array('status' => 200, 'msg' => '验证成功');
    }

    /**
     * 挑战盐种子同步：后台修改 challenge_secret 后自动覆盖 JS 文件
     *  1. 重写 static/pow.seed.js（兜底注入 window.POW_SEED）
     *  2. 原地替换 static/pow.js 中的 __POW_SEED__ 占位符
     */
    public function syncSecret()
    {
        $cfg = $this->config();
        $secret = (string)$cfg['challenge_secret'];
        $dir = dirname(__DIR__) . '/static';
        $metaFile = $dir . '/.seed_sync';
        $hash = md5($secret);
        if (is_file($metaFile) && trim((string)@file_get_contents($metaFile)) === $hash) {
            return true; # 已同步，跳过
        }
        if (!is_dir($dir) || !is_writable($dir)) {
            return false;
        }
        $json = json_encode($secret, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        # 1. 兜底种子文件（混淆后的 pow.js 也能从这里取到种子）
        @file_put_contents($dir . '/pow.seed.js', '/* Auto-generated by Pow plugin. Do not edit. */window.POW_SEED=' . $json . ';');
        # 2. 原地替换 pow.js 中的种子占位符
        $jsFile = $dir . '/pow.js';
        if (is_file($jsFile) && is_writable($jsFile)) {
            $js = @file_get_contents($jsFile);
            if (is_string($js) && strpos($js, '__POW_SEED__') !== false) {
                @file_put_contents($jsFile, str_replace('__POW_SEED__', $json, $js));
            }
        }
        @file_put_contents($metaFile, $hash);
        return true;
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

        # 反调试与完整性保护结果
        $antidebug = (isset($env['antidebug']) && is_array($env['antidebug'])) ? $env['antidebug'] : array();
        if (in_array('code_tamper', $antidebug, true)) {
            # 求解函数被运行时篡改 / 劫持
            $add($strict ? 100 : 60, 'code_tamper');
        }
        if (in_array('debugger_trap', $antidebug, true)) {
            $add(50, 'debugger_trap');
        }
        if (in_array('devtools_open', $antidebug, true)) {
            $add(30, 'devtools_open');
        }
        if (in_array('console_tamper', $antidebug, true)) {
            $add(15, 'console_tamper');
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

        # 增强特征
        # UA 是 Chrome 但缺少 window.chrome（典型注入/仿真环境）
        $effectiveUa = ($envUa !== '') ? $envUa : $ua;
        if (isset($env['chromeObj']) && $env['chromeObj'] === false && stripos($effectiveUa, 'Chrome') !== false) {
            $add(20, 'no_chrome_obj');
        }
        # Headless 经典音频指纹（AudioContext 求和值命中已知 Headless 特征）
        if (isset($env['audio']) && is_string($env['audio']) && preg_match('/^124\.0\d*$/', $env['audio'])) {
            $add($strict ? 100 : 50, 'headless_audio');
        }
        if (empty($env['audio'])) {
            $add(8, 'no_audio');
        }
        # navigator.language 与 languages 不一致
        if (!empty($env['language']) && !empty($env['languages']) && is_array($env['languages'])
            && !in_array($env['language'], $env['languages'], true)) {
            $add(10, 'lang_mismatch');
        }
        # 桌面 UA 但缺少精确指针 / 悬停支持
        if (isset($env['pointerFine']) && $env['pointerFine'] === false && isset($env['touch']) && !$env['touch']) {
            $add(10, 'pointer_anomaly');
        }
        # 全程零鼠标/键盘/触摸交互，配合一定耗时判定脚本环境
        if ($elapsed > 300 && isset($env['interactions']) && intval($env['interactions']) === 0) {
            $add(12, 'no_interaction');
        }

        if ($elapsed > 0 && $elapsed < 15 && intval($cfg['difficulty']) >= 4) {
            $add(20, 'too_fast');
        }

        $score = min(100, $score);
        $hardFail = $strict && (
            in_array('bot_ua', $flags, true)
            || in_array('webdriver', $flags, true)
            || in_array('ua_mismatch', $flags, true)
            || in_array('code_tamper', $flags, true)
            || in_array('headless_audio', $flags, true)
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
        return $this->rawInput();
    }

    public function rawInput()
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

    # 用于频率限制与动态难度统计，不可由请求头伪造
    private function remoteIp()
    {
        return (string)$this->server('REMOTE_ADDR', '');
    }
}
