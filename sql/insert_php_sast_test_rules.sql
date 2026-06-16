-- PHP SAST vulnerable app test-rule seed
-- Generated for the attached schema. Safe to re-run: deletes only rule_ids prefixed with php_test_.
-- The PHP application is intentionally vulnerable and must never be deployed.
BEGIN;

-- Remove previous test-rule seed rows.
DELETE FROM sast.sast_pattern_rules WHERE language = 'php' AND rule_id LIKE 'php_test_%';
DELETE FROM sast.sast_sink_rules WHERE language = 'php' AND rule_id LIKE 'php_test_%';
DELETE FROM sast.sast_structural_rules WHERE language = 'php' AND rule_id LIKE 'php_test_%';
DELETE FROM sast.sast_rule_catalog WHERE language = 'php' AND rule_id LIKE 'php_test_%';

-- Global PHP taint sources used by the five TAINT test cases.
-- This does NOT delete existing source rows; it inserts missing rows only.
WITH source_rows(source_type, owner, method, annotation, language) AS (
    VALUES
        ('EXPRESSION', '', '', '$_GET', 'php'),
        ('EXPRESSION', '', '', '$_POST', 'php'),
        ('EXPRESSION', '', '', '$_REQUEST', 'php'),
        ('EXPRESSION', '', '', '$_COOKIE', 'php'),
        ('EXPRESSION', '', '', '$_FILES', 'php')
)
INSERT INTO sast.rule_source (source_type, owner, method, annotation, language)
SELECT s.source_type, s.owner, s.method, s.annotation, s.language
FROM source_rows s
WHERE NOT EXISTS (
    SELECT 1
    FROM sast.rule_source existing
    WHERE existing.language = s.language
      AND existing.source_type = s.source_type
      AND COALESCE(existing.owner, '') = s.owner
      AND COALESCE(existing.method, '') = s.method
      AND COALESCE(existing.annotation, '') = s.annotation
);

-- Rule catalog: 5 TAINT + 5 PATTERN + 5 STRUCTURAL + 5 LITERAL.
INSERT INTO sast.sast_rule_catalog (
    language, rule_family_id, rule_family_title, rule_id, rule_type, cwe, cwe_message,
    priority, ecosystem, notes, version, enabled, created_by, updated_by
)
VALUES
    ('php', 'php_test_sql_injection', 'SQL Injection', 'php_test_taint_sqli_mysqli_query', 'TAINT', 'CWE-89', 'Improper Neutralization of Special Elements used in an SQL Command', 'P1', 'php-core', 'Tainted request data reaches mysqli_query query argument.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_command_injection', 'Command Injection', 'php_test_taint_command_exec', 'TAINT', 'CWE-78', 'Improper Neutralization of Special Elements used in an OS Command', 'P1', 'php-core', 'Tainted request data reaches exec command argument.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_path_traversal', 'Path Traversal / Local File Read', 'php_test_taint_path_file_get_contents', 'TAINT', 'CWE-22', 'Improper Limitation of a Pathname to a Restricted Directory', 'P1', 'php-core', 'Tainted request data reaches file_get_contents path argument.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_xss', 'Cross-Site Scripting', 'php_test_taint_xss_echo', 'TAINT', 'CWE-79', 'Improper Neutralization of Input During Web Page Generation', 'P1', 'php-core', 'Tainted request data reaches echo output.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_unrestricted_upload_path', 'Unsafe Upload Destination', 'php_test_taint_upload_move_uploaded_file', 'TAINT', 'CWE-434', 'Unrestricted Upload of File with Dangerous Type', 'P1', 'php-core', 'Tainted filename reaches move_uploaded_file destination argument.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_weak_crypto', 'Weak Hashing Function', 'php_test_pattern_md5', 'PATTERN', 'CWE-327', 'Use of a Broken or Risky Cryptographic Algorithm', 'P2', 'php-core', 'Flags usage of md5.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_code_eval', 'Dynamic Code Evaluation', 'php_test_pattern_eval', 'PATTERN', 'CWE-95', 'Improper Neutralization of Directives in Dynamically Evaluated Code', 'P1', 'php-core', 'Flags usage of eval.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_deserialization', 'Unsafe Deserialization', 'php_test_pattern_unserialize', 'PATTERN', 'CWE-502', 'Deserialization of Untrusted Data', 'P1', 'php-core', 'Flags usage of unserialize.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_variable_pollution', 'Variable Pollution via extract', 'php_test_pattern_extract', 'PATTERN', 'CWE-915', 'Improperly Controlled Modification of Dynamically-Determined Object Attributes', 'P2', 'php-core', 'Flags usage of extract.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_string_assert', 'String Assertion Evaluation', 'php_test_pattern_assert_string', 'PATTERN', 'CWE-94', 'Improper Control of Generation of Code', 'P1', 'php-core', 'Flags usage of assert with string-like evaluation.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_controller_structure', 'Insecure Controller Structure', 'php_test_struct_user_profile_controller', 'STRUCTURAL', 'CWE-862', 'Missing Authorization', 'P2', 'php-app', 'Flags test fixture controller class shape for UserProfileController.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_controller_structure', 'Insecure Controller Structure', 'php_test_struct_admin_tools_controller', 'STRUCTURAL', 'CWE-862', 'Missing Authorization', 'P2', 'php-app', 'Flags test fixture controller class shape for AdminToolsController.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_controller_structure', 'Insecure Controller Structure', 'php_test_struct_file_download_controller', 'STRUCTURAL', 'CWE-862', 'Missing Authorization', 'P2', 'php-app', 'Flags test fixture controller class shape for FileDownloadController.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_controller_structure', 'Insecure Controller Structure', 'php_test_struct_template_preview_controller', 'STRUCTURAL', 'CWE-862', 'Missing Authorization', 'P2', 'php-app', 'Flags test fixture controller class shape for TemplatePreviewController.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_controller_structure', 'Insecure Controller Structure', 'php_test_struct_legacy_gateway_controller', 'STRUCTURAL', 'CWE-862', 'Missing Authorization', 'P2', 'php-app', 'Flags test fixture controller class shape for LegacyGatewayController.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_hardcoded_secret', 'Hardcoded Database Password', 'php_test_literal_hardcoded_db_password', 'LITERAL', 'CWE-798', 'Use of Hard-coded Credentials', 'P1', 'php-core', 'Flags hardcoded mysqli_connect password literal.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_cors', 'Wildcard CORS Origin', 'php_test_literal_cors_wildcard', 'LITERAL', 'CWE-942', 'Permissive Cross-domain Policy with Untrusted Domains', 'P2', 'php-core', 'Flags Access-Control-Allow-Origin wildcard literal.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_tls_verify_disabled', 'TLS Verification Disabled', 'php_test_literal_tls_verify_disabled', 'LITERAL', 'CWE-295', 'Improper Certificate Validation', 'P1', 'php-core', 'Flags curl SSL peer verification disabled literal.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_insecure_cookie', 'Cookie Secure Flag Disabled', 'php_test_literal_cookie_secure_false', 'LITERAL', 'CWE-614', 'Sensitive Cookie in HTTPS Session Without Secure Attribute', 'P2', 'php-core', 'Flags setcookie secure flag set to false.', 0, 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_verbose_errors', 'Verbose Error Display Enabled', 'php_test_literal_display_errors_on', 'LITERAL', 'CWE-209', 'Generation of Error Message Containing Sensitive Information', 'P3', 'php-core', 'Flags display_errors enabled literal.', 0, 1, 'sast-test-seed', 'sast-test-seed');

-- Taint sink rules: parameter positions are zero-based; mysqli_query query argument is position 1.
INSERT INTO sast.sast_sink_rules (
    language, rule_id, version, enabled, owner_fqtn, method_name, method_signature,
    taint_parameter_pos, created_by, updated_by
)
VALUES
    ('php', 'php_test_taint_sqli_mysqli_query', 0, 1, '', 'mysqli_query', '', 1, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_taint_command_exec', 0, 1, '', 'exec', '', 0, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_taint_path_file_get_contents', 0, 1, '', 'file_get_contents', '', 0, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_taint_xss_echo', 0, 1, '', 'echo', '', 0, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_taint_upload_move_uploaded_file', 0, 1, '', 'move_uploaded_file', '', 1, 'sast-test-seed', 'sast-test-seed');

-- Pattern rows: includes both PATTERN rules and LITERAL rules, because the schema stores literal matchers in sast_pattern_rules.
INSERT INTO sast.sast_pattern_rules (
    language, rule_id, version, enabled, owner_fqtn, method_name, method_signature,
    match_target, parameter_pos, operator, match_value, requires_constant, created_by, updated_by
)
VALUES
    ('php', 'php_test_pattern_md5', 0, 1, '', 'md5', '', 'CALLEE', -1, 'EQUALS', 'md5', false, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_pattern_eval', 0, 1, '', 'eval', '', 'CALLEE', -1, 'EQUALS', 'eval', false, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_pattern_unserialize', 0, 1, '', 'unserialize', '', 'CALLEE', -1, 'EQUALS', 'unserialize', false, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_pattern_extract', 0, 1, '', 'extract', '', 'CALLEE', -1, 'EQUALS', 'extract', false, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_pattern_assert_string', 0, 1, '', 'assert', '', 'CALLEE', -1, 'EQUALS', 'assert', false, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_literal_hardcoded_db_password', 0, 1, '', 'mysqli_connect', '', 'ARGUMENT', 2, 'EQUALS', 'root12345', true, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_literal_cors_wildcard', 0, 1, '', 'header', '', 'ARGUMENT', 0, 'CONTAINS', 'Access-Control-Allow-Origin: *', true, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_literal_tls_verify_disabled', 0, 1, '', 'curl_setopt', '', 'ARGUMENT', 2, 'EQUALS', 'false', true, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_literal_cookie_secure_false', 0, 1, '', 'setcookie', '', 'ARGUMENT', 5, 'EQUALS', 'false', true, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_literal_display_errors_on', 0, 1, '', 'ini_set', '', 'ARGUMENT', 1, 'EQUALS', '1', true, 'sast-test-seed', 'sast-test-seed');

-- Structural class rules: these are fixture-specific rules to guarantee 5 STRUCTURAL findings.
INSERT INTO sast.sast_structural_rules (
    language, rule_id, version, enabled, target_kind, parent_kind, target_class_fqtn,
    implements_interface, extends_class, method_name, method_signature, returns_value,
    required_methods_all_of, methods_noop_any_of, created_by, updated_by
)
VALUES
    ('php', 'php_test_struct_user_profile_controller', 0, 1, 'CLASS', NULL, 'UserProfileController', NULL, 'BaseController', NULL, NULL, NULL, NULL, NULL, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_struct_admin_tools_controller', 0, 1, 'CLASS', NULL, 'AdminToolsController', NULL, 'BaseController', NULL, NULL, NULL, NULL, NULL, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_struct_file_download_controller', 0, 1, 'CLASS', NULL, 'FileDownloadController', NULL, 'BaseController', NULL, NULL, NULL, NULL, NULL, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_struct_template_preview_controller', 0, 1, 'CLASS', NULL, 'TemplatePreviewController', NULL, 'BaseController', NULL, NULL, NULL, NULL, NULL, 'sast-test-seed', 'sast-test-seed'),
    ('php', 'php_test_struct_legacy_gateway_controller', 0, 1, 'CLASS', NULL, 'LegacyGatewayController', NULL, 'BaseController', NULL, NULL, NULL, NULL, NULL, 'sast-test-seed', 'sast-test-seed');

COMMIT;
