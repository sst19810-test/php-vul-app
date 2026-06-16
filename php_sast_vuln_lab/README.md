# PHP SAST Vulnerability Lab

This fixture is intentionally vulnerable and is only for local SAST scanner testing. Do not deploy it.

## Expected findings

| File | Line | Category | Rule ID |
|---|---:|---|---|
| `src/01_user_profile.php` | 26 | TAINT | `php_test_taint_sqli_mysqli_query` |
| `src/01_user_profile.php` | 29 | PATTERN | `php_test_pattern_md5` |
| `src/01_user_profile.php` | 16 | STRUCTURAL | `php_test_struct_user_profile_controller` |
| `src/01_user_profile.php` | 23 | LITERAL | `php_test_literal_hardcoded_db_password` |
| `src/02_admin_tools.php` | 26 | TAINT | `php_test_taint_command_exec` |
| `src/02_admin_tools.php` | 29 | PATTERN | `php_test_pattern_eval` |
| `src/02_admin_tools.php` | 16 | STRUCTURAL | `php_test_struct_admin_tools_controller` |
| `src/02_admin_tools.php` | 21 | LITERAL | `php_test_literal_cors_wildcard` |
| `src/03_file_download.php` | 31 | TAINT | `php_test_taint_path_file_get_contents` |
| `src/03_file_download.php` | 28 | PATTERN | `php_test_pattern_unserialize` |
| `src/03_file_download.php` | 16 | STRUCTURAL | `php_test_struct_file_download_controller` |
| `src/03_file_download.php` | 24 | LITERAL | `php_test_literal_tls_verify_disabled` |
| `src/04_template_preview.php` | 31 | TAINT | `php_test_taint_xss_echo` |
| `src/04_template_preview.php` | 28 | PATTERN | `php_test_pattern_extract` |
| `src/04_template_preview.php` | 16 | STRUCTURAL | `php_test_struct_template_preview_controller` |
| `src/04_template_preview.php` | 24 | LITERAL | `php_test_literal_cookie_secure_false` |
| `src/05_legacy_gateway.php` | 28 | TAINT | `php_test_taint_upload_move_uploaded_file` |
| `src/05_legacy_gateway.php` | 33 | PATTERN | `php_test_pattern_assert_string` |
| `src/05_legacy_gateway.php` | 16 | STRUCTURAL | `php_test_struct_legacy_gateway_controller` |
| `src/05_legacy_gateway.php` | 21 | LITERAL | `php_test_literal_display_errors_on` |

## DB seed

Run `sql/insert_php_sast_test_rules.sql` against the database containing the attached `sast` schema.

The seed is re-runnable. It deletes only rows where `rule_id LIKE 'php_test_%'`. It does not delete your existing PHP `rule_source` rows; it inserts missing source rows only.

## Notes

- There are 5 PHP source files.
- There are 20 intended findings: 5 TAINT, 5 PATTERN, 5 STRUCTURAL, and 5 LITERAL.
- Literal matchers are inserted into `sast.sast_pattern_rules` with `rule_type = 'LITERAL'` in `sast.sast_rule_catalog`, because the supplied schema has no dedicated literal-rule table.
- Global PHP functions use `owner_fqtn = ''`, matching the common extractor representation for non-class functions.
