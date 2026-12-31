![Version](https://img.shields.io/badge/version-0.1.0-orange) ![PHP](https://img.shields.io/badge/PHP-7.4-777BB4?logo=php&logoColor=white) ![License: MITNC](https://img.shields.io/badge/License-MITNC-green.svg)

# Pow：内置 PoW + 浏览器环境检查验证码

智简魔方业务管理系统 V10 图形验证码插件。**无需任何第三方密钥或外部接口**，全部校验在自有服务器完成：进入页面自动签发 SHA-256 挑战，浏览器静默求解工作量证明并上报环境特征，全部通过后回调系统完成验证。

验证框的 DOM 结构与 CSS 与 `www.1tg.click` 登录页的验证框 **1:1 还原**（CSS 逐字节一致），包含旋转环、跳动三点、底部扫光、绿色对勾描边动画与失败重试交互。

## 特性

- **纯内置**：不依赖腾讯云 / reCAPTCHA / hCaptcha 等外部服务，无密钥、无额度、无外网请求。
- **SHA-256 PoW**：服务端签发随机挑战，前端内置纯 JS SHA-256（不依赖 WebCrypto，HTTP 站点同样可用）分块求解，不卡 UI。
- **浏览器环境检查**：采集 Canvas / WebGL / 字体 / 屏幕 / 时区 / 语言 / 插件 / 硬件信息与自动化特征，前后端联合评分。
- **一次性票据**：挑战绑定有效期、User-Agent（可选 IP），验证成功立即作废，防重放。
- **防刷**：单 IP 每分钟挑战次数限制（取 `REMOTE_ADDR`，不受伪造 `X-Forwarded-For` 影响）。
- **1:1 样式**：`正在验证 / 验证通过 / 验证未通过，点击重试` 三态与 1tgCaptcha 登录页一致。
- **后台自测**：插件设置中提供「立即验证 / ✔验证成功」测试按钮。

## 目录结构

```
public/plugins/captcha/pow/
├── Pow.php                       # 插件入口（install / uninstall / Describe / DescribeAdmin / Verify / Config）
├── config.php                    # 后台配置表单
├── config/
│   └── config.php                # 内置默认参数
├── controller/
│   └── IndexController.php       # 内置接口：挑战签发、环境检查
├── logic/
│   ├── PowLogic.php              # 前台/后台 HTML 输出与系统验证入口
│   └── PowService.php            # 挑战签发、环境评分、票据核验
├── static/
│   ├── pow.css                   # 1:1 验证框样式
│   └── pow.js                    # 纯 JS SHA-256、环境采集、状态机
└── README.md
```

## 安装

1. 将 `pow` 文件夹上传到站点目录 `public/plugins/captcha/` 下（最终路径 `public/plugins/captcha/pow/Pow.php`）。
2. 进入后台 **认证安全 → 验证码接口**（或插件管理），找到「内置 PoW 环境验证」并点击安装、启用。
3. 在需要验证码的场景（登录、注册、找回密码、后台登录等）选择该验证码接口即可，无需填写任何密钥。
4. 可在插件设置中点击「立即验证」测试前台/后台效果。

> 系统自带路由 `captcha/[:_plugin]/[:_controller]/[:_action]` 免登录且支持跨域，因此本插件**不需要** `route.php`；接口地址为 `/captcha/pow/index/challenge` 与 `/captcha/pow/index/telemetry`。

## 配置项

| 配置键 | 默认值 | 说明 |
| --- | --- | --- |
| `module_name` | 内置 PoW 环境验证 | 后台显示名称 |
| `difficulty` | `4` | PoW 难度（SHA-256 十六进制前导零个数），建议 3~6。4 约 0.3~1 秒；6 约数十秒 |
| `challenge_ttl` | `300` | 挑战有效期（秒），范围 60~900 |
| `env_strict` | 开启 | 严格环境检查：直接拦截 `navigator.webdriver`、Headless、自动化全局变量等特征 |
| `env_threshold` | `60` | 环境风险分阈值（0~100），达到即拒绝；误判率偏高时调大 |
| `bind_ua` | 开启 | 校验签发挑战与提交验证时 `User-Agent` 一致 |
| `bind_ip` | 关闭 | 校验 IP 一致；站点套 CDN 或用户 IP 变动时保持关闭 |
| `rate_limit` | `30` | 单 IP 每分钟最多签发挑战次数，0 表示不限制 |
| `min_solve_ms` | `0` | 最短求解耗时（毫秒），0 不限制；如设 20 可拦截本地脚本秒解 |

## 工作流程

```
浏览器                                     魔方服务端
  │  GET /captcha/pow/index/challenge  ──▶  生成 ticket + 随机 salt + 前缀
  │  ◀── {ticket, challenge, prefix, difficulty, expires_in}
  │
  │  分块求解 sha256(salt:nonce) 以 prefix 开头
  │  采集浏览器环境特征 env + 求解耗时 elapsed
  │
  │  POST /captcha/pow/index/telemetry  ──▶  校验 UA / 请求头 / 环境评分
  │  ◀── {status:200} 或 400（直接作废挑战）
  │
  │  验证框切为「验证通过」，调用系统 captchaCheckSuccsss(true, nonce, ticket)
  │                                        ──▶  PowVerify() 二次核验哈希前缀、
  │                                             有效期、UA/IP、票据未使用，成功后作废票据
```

### 接口协议

**1. 签发挑战** `GET /captcha/pow/index/challenge`

```json
{
  "status": 200,
  "msg": "ok",
  "data": {
    "ticket": "267d035b7c619115c51a1c2940d1e00d",
    "challenge": "5b239fca609155d473a8fc913c48e33b",
    "difficulty": 4,
    "prefix": "0000",
    "algorithm": "SHA-256",
    "expires_in": 300
  }
}
```

**2. 环境检查** `POST /captcha/pow/index/telemetry`（`Content-Type: application/json`）

```json
{
  "ticket": "267d035b7c619115c51a1c2940d1e00d",
  "elapsed": 386,
  "env": {
    "ua": "Mozilla/5.0 ...",
    "languages": ["zh-CN", "zh"],
    "timezone": "Asia/Shanghai",
    "screen": "1920x1080x1920x1040x24",
    "canvas": "a1b2c3d4",
    "webglRenderer": "ANGLE (Intel, ...)",
    "webdriver": false,
    "automation": []
  }
}
```

返回 `{"status":200,"msg":"ok","data":{"score":0,"passed":true}}`；不通过返回 `400` 并作废当前挑战。

**3. 系统验证回调** `PowVerify($param)`

系统在 `captchaCheckSuccsss(true, captcha, token)` 后传入：

```php
$param = [
    'captcha' => '24839',                          // PoW nonce
    'token'   => '267d035b7c619115c51a1c2940d1e00d', // ticket
];
```

返回 `['status' => 200, 'msg' => '验证成功']` 或 `['status' => 400, 'msg' => '...']`。

## 浏览器环境检查说明

服务端对前端上报的特征与服务端请求头联合评分（0~100，越低越可信）：

| 检查项 | 处理 |
| --- | --- |
| 常见爬虫 UA（curl / python-requests / Go-http-client / Postman 等）、HeadlessChrome | 直接判定失败 |
| 前端 `navigator.userAgent` 与服务端 `User-Agent` 不一致 | 直接判定失败 |
| `navigator.webdriver = true` | 严格模式下直接判定失败 |
| 自动化全局变量（`__playwright`、`__puppeteer`、`__selenium`、`domAutomation` 等） | 严格模式下直接判定失败 |
| 软件渲染 WebGL（SwiftShader / llvmpipe / Mesa OffScreen 等） | +40 分 |
| 缺少 Canvas / WebGL / 屏幕 / 时区 / 语言等特征 | 分别 +12 ~ +25 分 |
| 无 Cookie、无 localStorage、页面不可见 | 分别 +10 ~ +15 分 |
| 缺少 `Accept-Language`、求解耗时异常偏短 | 分别 +12 / +20 分 |
| 累计风险分 ≥ `env_threshold` | 判定失败 |

> 风控属于启发式判断，正常浏览器一般得 0 分；若遇到小众浏览器误判，可关闭「严格环境检查」或调大「环境风险分阈值」。

## 常见问题

**Q：套了 CDN 后所有人验证失败？**
关闭「校验 IP 一致性」，或按魔方文档在站点配置真实访客 IP 头后再开启。频率限制始终使用 `REMOTE_ADDR`，不会被 CDN 影响。

**Q：难度选多少合适？**
默认 4 在普通电脑/手机上约 0.3~1 秒，体验接近 1tg.click；追求更强防护可选 5（约 1~3 秒）。不建议超过 6。

**Q：后台插件测试一直显示验证未通过？**
请确认站点已启用该验证码接口、接口 `/captcha/pow/index/challenge` 可正常访问（返回 JSON），且浏览器未安装会注入自动化特征的扩展。

**Q：能否自定义文案或配色？**
样式集中在 `static/pow.css`，文案在 `static/pow.js` 的 `setState()` 调用处（`正在验证` / `验证通过` / `验证未通过，点击重试`），可按需微调，默认与 1tgCaptcha 登录页保持一致。

## 许可

本项目基于 **MITNC** 许可发布，详见徽章说明。
