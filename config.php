<?php
/**
 * @desc 插件后台配置（在插件设置中显示）
 */
return array(
    'module_name' => array(
        'title' => '名称',
        'type'  => 'text',
        'value' => '内置 PoW 环境验证',
        'tip'   => 'friendly name',
        'size'  => 200,
    ),
    'difficulty' => array(
        'title' => 'PoW 难度',
        'type'  => 'text',
        'value' => 4,
        'tip'   => 'SHA-256 十六进制前导零个数，建议 3~6（4 约 0.3~1 秒，6 约数十秒）',
        'size'  => 200,
    ),
    'challenge_ttl' => array(
        'title' => '挑战有效期（秒）',
        'type'  => 'text',
        'value' => 300,
        'tip'   => '挑战签发后的有效时间，超时需重新验证',
        'size'  => 200,
    ),
    'env_strict' => array(
        'title' => '严格环境检查',
        'type'  => 'select',
        'options' => array(
            '1' => '开启',
            '0' => '关闭',
        ),
        'value' => '1',
        'tip'   => '开启后直接拦截 webdriver / Headless / 常见自动化特征',
        'size'  => 200,
    ),
    'env_threshold' => array(
        'title' => '环境风险分阈值',
        'type'  => 'text',
        'value' => 60,
        'tip'   => '0~100，风险分达到该值即拒绝；误判率高可调大',
        'size'  => 200,
    ),
    'bind_ua' => array(
        'title' => '校验 User-Agent 一致性',
        'type'  => 'select',
        'options' => array(
            '1' => '开启',
            '0' => '关闭',
        ),
        'value' => '1',
        'tip'   => '要求签发挑战与提交验证时浏览器 User-Agent 一致',
        'size'  => 200,
    ),
    'bind_ip' => array(
        'title' => '校验 IP 一致性',
        'type'  => 'select',
        'options' => array(
            '1' => '开启',
            '0' => '关闭',
        ),
        'value' => '0',
        'tip'   => '套 CDN 或动态 IP 时建议关闭，避免误拦',
        'size'  => 200,
    ),
    'rate_limit' => array(
        'title' => '单 IP 每分钟挑战上限',
        'type'  => 'text',
        'value' => 30,
        'tip'   => '防止恶意脚本高频请求挑战接口',
        'size'  => 200,
    ),
    'min_solve_ms' => array(
        'title' => '最短求解耗时（毫秒）',
        'type'  => 'text',
        'value' => 0,
        'tip'   => '0 表示不限制；如 20 可拦截本地高速脚本秒解',
        'size'  => 200,
    ),
);
