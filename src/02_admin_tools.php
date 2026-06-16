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

class AdminToolsController extends BaseController
{
    public function diagnostics(): void
    {
        // LITERAL FINDING: wildcard CORS header.
        header('Access-Control-Allow-Origin: *');

        $host = $_POST['host'] ?? '127.0.0.1';

        // TAINT FINDING: user-controlled host reaches command execution sink.
        exec('ping -c 1 ' . $host, $output);

        // PATTERN FINDING: eval usage.
        eval('$diagnosticsEnabled = true;');

        $this->render('<pre>' . implode("\n", $output ?? []) . '</pre>');
    }
}

$controller = new AdminToolsController();
$controller->diagnostics();
