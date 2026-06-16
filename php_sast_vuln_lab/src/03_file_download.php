<?php
/**
 * INTENTIONALLY VULNERABLE: SAST test fixture only. Do not deploy.
 */

if (!class_exists('BaseController')) {
    abstract class BaseController
    {
        public function render(string $html): void
        {
            echo $html;
        }
    }
}

class FileDownloadController extends BaseController
{
    public function download(): void
    {
        $page = $_GET['page'] ?? 'home.html';

        // LITERAL FINDING: TLS peer verification disabled.
        $ch = curl_init('https://example.test/internal-feed');
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);

        // PATTERN FINDING: unsafe deserialization usage.
        $cachedConfig = 'a:1:{s:5:"theme";s:4:"dark";}';
        $config = unserialize($cachedConfig);

        // TAINT FINDING: user-controlled page reaches file read sink.
        $content = file_get_contents(__DIR__ . '/pages/' . $page);

        $this->render('<pre>' . print_r($config, true) . "\n" . $content . '</pre>');
    }
}

$controller = new FileDownloadController();
$controller->download();
