<?php
namespace captcha\pow\controller;

use app\home\controller\BaseController;
use captcha\pow\logic\PowService;

/**
 * @desc 验证码内置接口
 * 系统默认路由（免登录、支持跨域）：
 *   GET  /captcha/pow/index/challenge   签发 SHA-256 PoW 挑战
 *   POST /captcha/pow/index/telemetry   上报并校验浏览器环境特征 / 本地自检异常
 *   POST /captcha/pow/index/confirm     异步确认：复核 PoW 并签发真实通过凭证
 */
class IndexController extends BaseController
{
    # 签发挑战
    public function challenge()
    {
        $service = new PowService();
        return json($service->issue());
    }

    # 浏览器环境检查 / 本地自检上报
    public function telemetry()
    {
        $service = new PowService();
        return json($service->report());
    }

    # 异步确认：签发真实通过凭证
    public function confirm()
    {
        $service = new PowService();
        return json($service->confirm($service->rawInput()));
    }
}
