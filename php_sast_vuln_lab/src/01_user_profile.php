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

class UserProfileController extends BaseController
{
    public function show(): void
    {
        $id = $_GET['id'] ?? '0';

        // LITERAL FINDING: hardcoded database password.
        $conn = mysqli_connect('localhost', 'root', 'root12345', 'sast_lab');

        // TAINT FINDING: user-controlled id reaches SQL query sink.
        $result = mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . $id);

        // PATTERN FINDING: weak hashing function usage.
        $legacyHash = md5($id);

        $this->render('<pre>' . print_r($result, true) . '</pre>');
    }
}

$controller = new UserProfileController();
$controller->show();
