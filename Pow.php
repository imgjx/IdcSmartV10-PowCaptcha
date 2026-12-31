<?php
namespace captcha\pow;

use app\common\lib\Plugin;
use captcha\pow\logic\PowLogic;
use think\facade\Db;

/**
 * @desc 内置 PoW + 浏览器环境检查验证（无需第三方密钥）
 * @author Pow
 * @version 0.1.1
 */
class Pow extends Plugin
{
    public $info = array(
        'name'        => 'Pow',
        'title'       => '内置 PoW 环境验证',
        'description' => '内置 SHA-256 工作量证明 + 浏览器环境检查，无需第三方密钥，样式 1:1 还原 1tgCaptcha 登录页验证框',
        'author'      => 'Pow',
        'version'     => '0.1.1',
        'help_url'    => '',
        'author_url'  => '',
        'url'         => '',
    );

    public function install()
    {
        return true;
    }

    public function uninstall()
    {
        return true;
    }

    # 获取前台验证码 HTML
    public function PowDescribe()
    {
        $PowLogic = new PowLogic();
        return $PowLogic->describe(false);
    }

    # 获取后台测试验证码 HTML
    public function PowDescribeAdmin()
    {
        $PowLogic = new PowLogic();
        return $PowLogic->describe(true);
    }

    # 系统回调验证：param['captcha']=nonce, param['token']=ticket
    public function PowVerify($param)
    {
        $PowLogic = new PowLogic();
        return $PowLogic->verify($param);
    }

    # 获取插件配置（数据库配置覆盖内置默认值）
    public function Config()
    {
        $config = Db::name('plugin')->where('name', $this->info['name'])->value('config');
        if (!empty($config) && $config != 'null') {
            $config = json_decode($config, true);
        } else {
            $config = array();
        }
        $con = require dirname(__DIR__) . '/pow/config/config.php';
        return array_merge($con, is_array($config) ? $config : array());
    }
}
