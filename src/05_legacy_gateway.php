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

class LegacyGatewayController extends BaseController
{
    public function upload(): void
    {
        // LITERAL FINDING: verbose error display enabled.
        ini_set('display_errors', '1');

        $requestedName = $_POST['filename'] ?? 'upload.bin';
        $tmpPath = $_FILES['upload']['tmp_name'] ?? '/tmp/missing-upload';
        $destination = __DIR__ . '/uploads/' . $requestedName;

        // TAINT FINDING: user-controlled filename reaches upload destination sink.
        move_uploaded_file($tmpPath, $destination);

        $featureFlag = false;

        // PATTERN FINDING: string assertion usage.
        assert('$featureFlag === true');

        $this->render('uploaded');
    }
}

$controller = new LegacyGatewayController();
$controller->upload();
