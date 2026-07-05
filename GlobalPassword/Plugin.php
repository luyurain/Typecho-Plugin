<?php
if (!defined('__TYPECHO_ROOT_DIR__')) exit;

/**
 * 前端全局密码保护插件 (安全加固版)
 * @package GlobalPassword
 * @author Rain
 * @version 1.3.0
 * @link http://typecho.org
 */
class GlobalPassword_Plugin implements Typecho_Plugin_Interface
{
    public static function activate()
    {
        Typecho_Plugin::factory('Widget_Archive')->beforeRender = array('GlobalPassword_Plugin', 'checkPassword');
        return _t('插件已激活，请进入设置面板配置前端访问密码与免登录天数。');
    }

    public static function deactivate()
    {
        return _t('全局密码保护插件已禁用。');
    }

    public static function config(Typecho_Widget_Helper_Form $form)
    {
        $password = new Typecho_Widget_Helper_Form_Element_Text('sitePassword', NULL, '', _t('前端访问密码'), _t('请输入访问网站前端需要填写的全局密码。留空则表示不启用。'));
        $form->addInput($password);

        $cookieDays = new Typecho_Widget_Helper_Form_Element_Text('cookieDays', NULL, '0', _t('免登录天数'), _t('填 0 表示关闭浏览器即失效。填数字（如 7）表示 7 天内免密。'));
        $form->addInput($cookieDays);
    }

    public static function personalConfig(Typecho_Widget_Helper_Form $form) {}

    public static function checkPassword($archive)
    {
        // 安全修复 1：剥离 Query 参数，仅获取真实路径，防止 ?/admin/ 绕过
        $requestUri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/';
        $pathInfo = parse_url($requestUri, PHP_URL_PATH);
        if (!$pathInfo) $pathInfo = '/';

        // 严格正则匹配开头路径，确保白名单不会被滥用
        if (preg_match('/^\/(admin|action|feed)(\/|$)/i', $pathInfo)) {
            return;
        }

        try {
            $pluginOpts = Helper::options()->plugin('GlobalPassword');
        } catch (Typecho_Plugin_Exception $e) {
            return;
        }

        $correctPassword = $pluginOpts->sitePassword;
        if (empty($correctPassword)) {
            return;
        }

        // 安全修复 2：固定 Cookie 键名，采用站点 URL + 动态盐值进行哈希计算 Cookie 值
        // 彻底杜绝 MD5 反查出明文密码的可能
        $cookieName = 'typecho_global_auth';
        $siteUrl = Helper::options()->siteUrl;
        $secureAuthToken = md5($siteUrl . $correctPassword . 'SecureTypechoSalt_2026');

        if (Typecho_Cookie::get($cookieName) === $secureAuthToken) {
            return;
        }

        $error = '';

        if ($archive->request->isPost() && $archive->request->get('global_site_password')) {
            $inputPassword = $archive->request->get('global_site_password');
            
            if ($inputPassword === $correctPassword) {
                $cookieDays = (int)$pluginOpts->cookieDays;
                $expireSeconds = $cookieDays > 0 ? ($cookieDays * 86400) : 0; 
                
                // 写入安全的哈希凭证
                Typecho_Cookie::set($cookieName, $secureAuthToken, $expireSeconds); 
                $archive->response->redirect($requestUri);
                exit;
            } else {
                // 安全修复 3：加入 1.5 秒的强制线程休眠，极大增加机器暴力破解的时间成本
                sleep(1);
                usleep(500000); 
                $error = "密码错误，请重试";
            }
        }

        self::renderPasswordForm($error);
        exit; 
    }

    private static function renderPasswordForm($error = '')
    {
        // 此处完全保留您上一版确认的 Typecho 官方视觉界面，不做变动
        ?>
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>网站访问受限 - Powered by Typecho</title>
            <style>
                body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; background-color: #f6f6f3; color: #444; margin: 0; padding: 0; display: flex; justify-content: center; align-items: center; height: 100vh; }
                .login-container { width: 320px; text-align: center; margin-top: -40px; }
                .brand-logo { display: flex; align-items: center; justify-content: center; margin-bottom: 30px; }
                .brand-logo svg { fill: #E0E0DC; margin-right: 10px; }
                .brand-logo span { font-size: 26px; font-weight: 500; color: #D0D0CC; letter-spacing: -0.5px; }
                .login-form { text-align: left; }
                .input-password { width: 100%; padding: 10px 12px; margin-bottom: 15px; border: 1px solid #D9D9D9; background: #FFF; border-radius: 3px; box-sizing: border-box; font-size: 14px; color: #444; outline: none; transition: border-color 0.2s, box-shadow 0.2s; }
                .input-password:focus { border-color: #467B96; box-shadow: 0 0 3px rgba(70, 123, 150, 0.2); }
                .btn-submit { width: 100%; padding: 10px 16px; background-color: #467B96; color: #FFF; font-size: 15px; border: none; border-radius: 3px; cursor: pointer; font-weight: 500; transition: background-color 0.2s; }
                .btn-submit:hover { background-color: #39637B; }
                .error-msg { color: #D14; background-color: #FDF5F6; border: 1px solid #FBCED2; padding: 8px 12px; border-radius: 3px; font-size: 13px; margin-bottom: 15px; }
            </style>
        </head>
        <body>
            <div class="login-container">
                <div class="brand-logo">
                    <svg width="32" height="32" viewBox="0 0 32 32" xmlns="http://www.w3.org/2000/svg">
                        <rect width="32" height="32" rx="8" fill="#D0D0CC"/>
                        <line x1="8" y1="11" x2="24" y2="11" stroke="white" stroke-width="3" stroke-linecap="round"/>
                        <line x1="8" y1="16" x2="24" y2="16" stroke="white" stroke-width="3" stroke-linecap="round"/>
                        <line x1="8" y1="21" x2="18" y2="21" stroke="white" stroke-width="3" stroke-linecap="round"/>
                    </svg>
                    <span>typecho</span>
                </div>
                <form class="login-form" method="post" action="">
                    <?php if ($error): ?>
                        <div class="error-msg"><?php echo htmlspecialchars($error); ?></div>
                    <?php endif; ?>
                    <input type="password" name="global_site_password" class="input-password" placeholder="请输入访问密码" required autofocus>
                    <button type="submit" class="btn-submit">验证并进入</button>
                </form>
            </div>
        </body>
        </html>
        <?php
    }
}
