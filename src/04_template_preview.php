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

class TemplatePreviewController extends BaseController
{
    public function preview(): void
    {
        $name = $_GET['name'] ?? 'guest';
        $sessionId = $_COOKIE['sid'] ?? 'debug-session';

        // LITERAL FINDING: cookie Secure and HttpOnly flags are disabled.
        setcookie('preview_session', $sessionId, 0, '/', '', false, false);

        // PATTERN FINDING: extract can introduce variable pollution.
        $viewData = ['title' => 'Preview', 'isAdmin' => false];
        extract($viewData);

        // TAINT FINDING: user-controlled name reaches HTML output sink.
        echo '<h1>' . $title . '</h1><div>Hello ' . $name . '</div>';
    }
}

$controller = new TemplatePreviewController();
$controller->preview();
