#!/usr/bin/env python3
"""Unit and offline integration tests for roles/vaultwarden."""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from tests.ansible_test_helpers import (
    ProbeCase,
    assert_disabled_role_skips,
    load_yaml,
    make_jinja_env,
    parse_unit_sections,
    run_assertion_probe_batch,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "vaultwarden"
NGINX_ROLE_DIR = REPO_ROOT / "roles" / "nginx"
DEFAULTS_PATH = ROLE_DIR / "defaults" / "main.yml"
FILES_DIR = ROLE_DIR / "files"
TEMPLATES_DIR = ROLE_DIR / "templates"
BACKUP_SCRIPT = FILES_DIR / "vaultwarden-backup.sh"


class TestVaultwardenRole(unittest.TestCase):
    """Tests for opt-in Vaultwarden role, templates, units, and backups."""

    def test_disabled_by_default_skips_configure(self) -> None:
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        self.assertIs(defaults["vaultwarden_enabled"], False)
        assert_disabled_role_skips(self, ROLE_DIR)

    def test_vaultwarden_conf_template_non_secret(self) -> None:
        env = make_jinja_env(TEMPLATES_DIR)
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        ctx = dict(defaults)
        ctx.update(
            {
                "vaultwarden_domain": "https://vault.example.com",
                "vaultwarden_extra_env": {
                    "SMTP_PORT": "587",
                    "ORG_CREATION_USERS": "none",
                },
            }
        )
        rendered = env.get_template("vaultwarden.conf.j2").render(ctx)
        self.assertIn("DATA_FOLDER=/var/lib/vaultwarden", rendered)
        self.assertIn("TMP_FOLDER=/var/cache/vaultwarden/tmp", rendered)
        self.assertIn("DOMAIN=https://vault.example.com", rendered)
        self.assertIn("WEB_VAULT_ENABLED=true", rendered)
        self.assertIn(
            "WEB_VAULT_FOLDER=/usr/share/webapps/vaultwarden-web",
            rendered,
        )
        self.assertIn("ENABLE_WEBSOCKET=false", rendered)
        self.assertIn("SIGNUPS_ALLOWED=false", rendered)
        self.assertIn("INVITATIONS_ALLOWED=false", rendered)
        self.assertIn("PUSH_ENABLED=false", rendered)
        self.assertIn("ROCKET_ADDRESS=127.0.0.1", rendered)
        self.assertIn("ROCKET_PORT=8000", rendered)
        self.assertNotIn("ADMIN_TOKEN=", rendered)
        self.assertNotIn("DATABASE_URL=", rendered)
        org_pos = rendered.index("ORG_CREATION_USERS=none")
        smtp_pos = rendered.index("SMTP_PORT=587")
        self.assertLess(org_pos, smtp_pos)

        ctx["vaultwarden_web_vault_enabled"] = False
        ctx["vaultwarden_websocket_enabled"] = True
        disabled = env.get_template("vaultwarden.conf.j2").render(ctx)
        self.assertIn("WEB_VAULT_ENABLED=false", disabled)
        self.assertIn(
            "WEB_VAULT_FOLDER=/usr/share/webapps/vaultwarden-web",
            disabled,
        )
        self.assertIn("ENABLE_WEBSOCKET=true", disabled)

        for v6_host in ("::1", "2001:db8::1", "::ffff:127.0.0.1"):
            ctx["vaultwarden_rocket_address"] = v6_host
            v6_rendered = env.get_template("vaultwarden.conf.j2").render(ctx)
            self.assertIn(f"ROCKET_ADDRESS={v6_host}\n", v6_rendered)
            self.assertNotIn(f"ROCKET_ADDRESS=[{v6_host}]", v6_rendered)

    def test_vaultwarden_web_vault_folder_assertions(self) -> None:
        cfg_tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(cfg_tasks, list)
        assert_task = cfg_tasks[0]
        defaults = load_yaml(DEFAULTS_PATH)
        assert isinstance(defaults, dict)
        base_vars = dict(defaults)
        base_vars.update(
            {
                "vaultwarden_domain": "https://vault.example.com",
                "vaultwarden_origin_domain": "origin.example.com",
                "vaultwarden_certbot_enabled": False,
            }
        )
        cases = (
            ProbeCase("default_folder", {}, expect_pass=True),
            ProbeCase(
                "custom_folder",
                {"vaultwarden_web_vault_folder": "/opt/vw-web/dist"},
                expect_pass=True,
            ),
            ProbeCase(
                "empty_folder",
                {"vaultwarden_web_vault_folder": ""},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_web_vault_folder",),
            ),
            ProbeCase(
                "relative_folder",
                {"vaultwarden_web_vault_folder": "web-vault"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_web_vault_folder",),
            ),
            ProbeCase(
                "traversal_folder",
                {"vaultwarden_web_vault_folder": "/usr/share/../etc"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_web_vault_folder",),
            ),
            ProbeCase(
                "semicolon_folder",
                {"vaultwarden_web_vault_folder": "/usr/share/bad;path"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_web_vault_folder",),
            ),
            ProbeCase(
                "newline_folder",
                {"vaultwarden_web_vault_folder": "/usr/share/bad\npath"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_web_vault_folder",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_backup_systemd_units_ordering_and_hardening(self) -> None:
        for name in ("vaultwarden-backup.service", "vaultwarden-backup.timer"):
            path = FILES_DIR / name
            text = path.read_text(encoding="utf-8")
            self.assertTrue(
                text.endswith("\n") and not text.endswith("\n\n"),
                msg=f"{name} must end with single trailing newline",
            )
            sections = parse_unit_sections(path)
            for section, entries in sections.items():
                keys = [k for k, _ in entries]
                self.assertEqual(
                    keys,
                    sorted(keys),
                    msg=f"{name} [{section}] keys are not sorted",
                )

        svc = parse_unit_sections(FILES_DIR / "vaultwarden-backup.service")
        unit_map = dict(svc["Unit"])
        svc_map = dict(svc["Service"])
        self.assertEqual(
            unit_map["ConditionPathExists"],
            "/etc/vaultwarden/backup.env",
        )
        self.assertEqual(
            svc_map["LoadCredential"],
            "backup.env:/etc/vaultwarden/backup.env",
        )
        self.assertEqual(svc_map["CacheDirectory"], "vaultwarden-backup")
        self.assertEqual(svc_map["CacheDirectoryMode"], "0700")
        self.assertEqual(
            svc_map["Environment"],
            "TMPDIR=%C/vaultwarden-backup",
        )
        self.assertEqual(
            svc_map["ExecStart"],
            "/usr/local/sbin/vaultwarden-backup.sh",
        )
        self.assertEqual(svc_map["User"], "vaultwarden")
        self.assertEqual(svc_map["Group"], "vaultwarden")
        self.assertEqual(svc_map["CapabilityBoundingSet"], "")
        self.assertEqual(svc_map["IOSchedulingClass"], "best-effort")
        self.assertEqual(svc_map["IOSchedulingPriority"], "7")
        self.assertEqual(svc_map["Nice"], "15")
        self.assertEqual(svc_map["NoNewPrivileges"], "yes")
        self.assertEqual(svc_map["PrivateTmp"], "yes")
        self.assertNotIn("ProcSubset", svc_map)
        self.assertEqual(svc_map["ProtectProc"], "invisible")
        self.assertEqual(svc_map["ProtectSystem"], "strict")
        self.assertEqual(svc_map["ReadWritePaths"], "/var/lib/vaultwarden")
        self.assertEqual(svc_map["TimeoutStartSec"], "30m")
        self.assertEqual(svc_map["UMask"], "0077")

        dropin = (FILES_DIR / "10-secrets.conf").read_text(encoding="utf-8")
        self.assertIn("LimitNPROC=512", dropin)
        self.assertIn("CapabilityBoundingSet=", dropin)
        self.assertIn("NoNewPrivileges=yes", dropin)
        self.assertNotIn("ProcSubset", dropin)
        self.assertIn("ProtectProc=invisible", dropin)

    def test_vaultwarden_includes_shared_nginx_role(self) -> None:
        tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(tasks, list)
        includes = [
            t["ansible.builtin.include_role"]
            for t in tasks
            if isinstance(t, dict) and "ansible.builtin.include_role" in t
        ]
        self.assertEqual(
            includes,
            [
                {"name": "nginx", "tasks_from": "base.yml"},
                {"name": "nginx", "tasks_from": "vhost.yml"},
            ],
        )

    def test_backup_script_help_and_validation_errors(self) -> None:
        help_res = subprocess.run(
            [str(BACKUP_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("Usage: vaultwarden-backup.sh", help_res.stdout)
        self.assertIn("Exit codes:", help_res.stdout)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "rclone"
            stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)

            bad_env = {
                "PATH": (
                    f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"
                ),
            }
            missing_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=bad_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(missing_res.returncode, 0)
            self.assertIn("S3_BUCKET", missing_res.stderr)

            env = dict(bad_env)
            env.update(
                {
                    "S3_BUCKET": "my-bucket",
                    "S3_ACCESS_KEY_ID": "ak",
                    "S3_SECRET_ACCESS_KEY": "sk",
                    "BACKUP_ENCRYPTION_KEY": "pw",
                    "VAULTWARDEN_DATA_DIR": tmp_str,
                }
            )
            no_db = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(no_db.returncode, 0)
            self.assertIn("db.sqlite3", no_db.stderr)

            env["S3_ENDPOINT"] = "http://insecure.example.com"
            bad_ep = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_ep.returncode, 0)
            self.assertIn("https://", bad_ep.stderr)

            env.pop("S3_ENDPOINT")
            env["S3_BUCKET"] = "my-bucket/sub"
            bad_bucket = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_bucket.returncode, 0)
            self.assertIn("S3_BUCKET", bad_bucket.stderr)

            env["S3_BUCKET"] = "my-bucket"
            env["S3_PREFIX"] = "a/../b"
            bad_prefix = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_prefix.returncode, 0)
            self.assertIn("S3_PREFIX", bad_prefix.stderr)

            env.pop("S3_PREFIX")
            env["BACKUP_RETENTION_DAYS"] = "abc"
            bad_ret = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(bad_ret.returncode, 0)
            self.assertIn("BACKUP_RETENTION_DAYS", bad_ret.stderr)

    def test_backup_script_end_to_end_encrypted_sqlite_and_rclone(self) -> None:
        for tool in ("sqlite3", "gpg", "tar"):
            self.assertIsNotNone(shutil.which(tool), msg=f"missing {tool}")

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            data_dir = tmp / "data"
            data_dir.mkdir()
            (data_dir / "attachments").mkdir()
            (data_dir / "sends").mkdir()
            (data_dir / "icon_cache").mkdir()
            (data_dir / "tmp").mkdir()

            db_path = data_dir / "db.sqlite3"
            conn = sqlite3.connect(db_path)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("CREATE TABLE ciphers (id INTEGER, name TEXT);")
            conn.execute(
                "INSERT INTO ciphers VALUES (1, 'recovery-entry');"
            )
            conn.commit()
            conn.close()

            (data_dir / "config.json").write_text('{"a":1}\n', encoding="utf-8")
            (data_dir / "rsa_key.pem").write_text("KEYDATA\n", encoding="utf-8")
            (data_dir / "attachments" / "sample.bin").write_bytes(b"secretbin")
            (data_dir / "sends" / "s1").write_bytes(b"senddata")
            (data_dir / "icon_cache" / "skip.png").write_bytes(b"skip")
            (data_dir / "tmp" / "skip.tmp").write_bytes(b"skip")

            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            out_dir = tmp / "uploaded"
            out_dir.mkdir()
            log_path = tmp / "rclone.log"
            mock_rclone = bin_dir / "rclone"
            mock_rclone.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'printf "CMD=%s\\n" "$*" >> "$MOCK_LOG"\n'
                'printf "TYPE=%s\\n" "${RCLONE_CONFIG_BACKUP_TYPE:-}" '
                '>> "$MOCK_LOG"\n'
                'printf "ENDPOINT=%s\\n" "${RCLONE_CONFIG_BACKUP_ENDPOINT:-}" '
                '>> "$MOCK_LOG"\n'
                'printf "REGION=%s\\n" "${RCLONE_CONFIG_BACKUP_REGION:-}" '
                '>> "$MOCK_LOG"\n'
                'if [[ "$3" == "copyto" ]]; then\n'
                '  cp "$4" "$MOCK_OUT/$(basename "$5")"\n'
                "fi\n",
                encoding="utf-8",
            )
            mock_rclone.chmod(0o755)

            passphrase = "test-passphrase-for-backup"
            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "MOCK_LOG": str(log_path),
                "MOCK_OUT": str(out_dir),
                "S3_BUCKET": "vw-backups",
                "S3_ACCESS_KEY_ID": "test-ak",
                "S3_SECRET_ACCESS_KEY": "test-sk",
                "S3_ENDPOINT": "https://s3.example.com",
                "S3_REGION": "us-ashburn-1",
                "S3_PREFIX": "/daily/",
                "BACKUP_ENCRYPTION_KEY": passphrase,
                "BACKUP_RETENTION_DAYS": "08",
                "VAULTWARDEN_DATA_DIR": str(data_dir),
            }
            res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                msg=f"stdout={res.stdout}\nstderr={res.stderr}",
            )

            uploaded = list(out_dir.glob("vaultwarden-*.tar.gz.gpg"))
            self.assertEqual(len(uploaded), 1)
            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("TYPE=s3", log_text)
            self.assertIn("ENDPOINT=https://s3.example.com", log_text)
            self.assertIn("REGION=us-ashburn-1", log_text)
            self.assertIn("backup:vw-backups/daily/vaultwarden-", log_text)
            self.assertIn("--min-age 8d", log_text)
            self.assertIn("delete --include vaultwarden-*.tar.gz.gpg", log_text)

            gnupg_home = tmp / "dec-gnupg"
            gnupg_home.mkdir(mode=0o700)
            decrypted_tar = tmp / "decrypted.tar.gz"
            dec = subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--homedir",
                    str(gnupg_home),
                    "--no-options",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--decrypt",
                    "--output",
                    str(decrypted_tar),
                    str(uploaded[0]),
                ],
                input=passphrase,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(dec.returncode, 0, msg=dec.stderr)

            extract_dir = tmp / "extracted"
            extract_dir.mkdir()
            with tarfile.open(decrypted_tar, "r:gz") as tf:
                names = set(tf.getnames())
                tf.extractall(extract_dir)

            self.assertIn("./db.sqlite3", names)
            self.assertIn("./config.json", names)
            self.assertIn("./rsa_key.pem", names)
            self.assertIn("attachments/sample.bin", names)
            self.assertIn("sends/s1", names)
            self.assertFalse(any("icon_cache" in n for n in names))
            self.assertFalse(any("skip.tmp" in n for n in names))

            restored = sqlite3.connect(extract_dir / "db.sqlite3")
            rows = restored.execute("SELECT id, name FROM ciphers").fetchall()
            restored.close()
            self.assertEqual(rows, [(1, "recovery-entry")])

    def test_backup_script_rejects_symlink_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "rclone"
            stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)
            creds_dir = tmp / "creds"
            creds_dir.mkdir()
            (creds_dir / "backup.env").write_text(
                "S3_BUCKET=vw-backups\n"
                "S3_ACCESS_KEY_ID=ak\n"
                "S3_SECRET_ACCESS_KEY=sk\n"
                "BACKUP_ENCRYPTION_KEY=pw\n",
                encoding="utf-8",
            )
            data_dir = tmp / "data"
            data_dir.mkdir()
            secret = tmp / "secret.txt"
            secret.write_text("SECRET", encoding="utf-8")
            db_path = data_dir / "db.sqlite3"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE t (x INTEGER);")
            conn.close()
            (data_dir / "config.json").symlink_to(secret)
            env = {
                "PATH": (
                    f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"
                ),
                "CREDENTIALS_DIRECTORY": str(creds_dir),
                "VAULTWARDEN_DATA_DIR": str(data_dir),
            }
            res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("symlink", res.stderr)

    def test_backup_env_parser_disallows_shell_exec_and_unknown_keys(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "rclone"
            stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)
            marker = tmp / "pwned"
            creds_dir = tmp / "creds"
            creds_dir.mkdir()
            data_dir = tmp / "data"
            data_dir.mkdir()
            (creds_dir / "backup.env").write_text(
                "   \n"
                "  # comment line\n"
                "S3_BUCKET=vw-backups\n"
                "S3_ACCESS_KEY_ID=ak\n"
                "S3_SECRET_ACCESS_KEY=sk\n"
                f"BACKUP_ENCRYPTION_KEY=$(touch {marker})\n",
                encoding="utf-8",
            )
            env = {
                "PATH": (
                    f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"
                ),
                "CREDENTIALS_DIRECTORY": str(creds_dir),
                "VAULTWARDEN_DATA_DIR": str(data_dir),
            }
            res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertFalse(marker.exists())
            self.assertIn("db.sqlite3", res.stderr)

            (creds_dir / "backup.env").write_text(
                "EVIL_KEY=1\n", encoding="utf-8"
            )
            bad_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("Disallowed key", bad_res.stderr)
            self.assertIn("backup.env:1", bad_res.stderr)

            (creds_dir / "backup.env").write_text(
                "\n"
                "# comment\n"
                "S3_BUCKET=vw-backups\n"
                "EVIL_KEY=1\n",
                encoding="utf-8",
            )
            bad_key_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(bad_key_res.returncode, 0)
            self.assertIn("Disallowed key", bad_key_res.stderr)
            self.assertIn("backup.env:4", bad_key_res.stderr)

            (creds_dir / "backup.env").write_text(
                "\n"
                "# comment\n"
                "MISSING_EQUALS\n",
                encoding="utf-8",
            )
            bad_eq_res = subprocess.run(
                [str(BACKUP_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertNotEqual(bad_eq_res.returncode, 0)
            self.assertIn("missing '='", bad_eq_res.stderr)
            self.assertIn("backup.env:3", bad_eq_res.stderr)

    def test_configure_no_log_and_assertions(self) -> None:
        cfg_tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        assert isinstance(cfg_tasks, list)
        render_tasks = [
            t
            for t in cfg_tasks
            if isinstance(t, dict)
            and t.get("name") == "Render /etc/vaultwarden/vaultwarden.conf"
        ]
        self.assertEqual(len(render_tasks), 1)
        self.assertEqual(
            render_tasks[0].get("no_log"),
            "{{ (vaultwarden_subpath | length > 0) | bool }}",
        )

        assert_task = cfg_tasks[0]
        base_vars = {
            "vaultwarden_domain": "https://vault.example.com",
            "vaultwarden_origin_domain": "origin.example.com",
            "vaultwarden_subpath": "",
            "vaultwarden_certbot_enabled": True,
            "vaultwarden_certbot_email": "ops@example.com",
            "vaultwarden_web_vault_folder": (
                "/usr/share/webapps/vaultwarden-web"
            ),
            "vaultwarden_extra_env": {"SMTP_PORT": "587"},
            "vaultwarden_rocket_address": "127.0.0.1",
            "vaultwarden_rocket_port": 8000,
            "vaultwarden_icon_redirect_code": 302,
        }
        cases = (
            ProbeCase("valid_default", {}, expect_pass=True),
            ProbeCase(
                "valid_port_and_subpath",
                {
                    "vaultwarden_domain": (
                        "https://vault.example.com:8443/secret"
                    ),
                    "vaultwarden_subpath": "/secret",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "valid_rocket_hostname_string_port_and_redirect_codes",
                {
                    "vaultwarden_rocket_address": "vault-backend.internal",
                    "vaultwarden_rocket_port": "65535",
                    "vaultwarden_icon_redirect_code": "308",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "valid_min_port_and_301_redirect",
                {
                    "vaultwarden_rocket_address": "localhost",
                    "vaultwarden_rocket_port": 1,
                    "vaultwarden_icon_redirect_code": 301,
                },
                expect_pass=True,
            ),
            ProbeCase(
                "valid_307_redirect",
                {"vaultwarden_icon_redirect_code": 307},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_loopback",
                {"vaultwarden_rocket_address": "::1"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_unspecified",
                {"vaultwarden_rocket_address": "::"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_trailing_double_colon",
                {"vaultwarden_rocket_address": "2001:db8::"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_compressed",
                {"vaultwarden_rocket_address": "2001:db8::1"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_v4_mapped",
                {"vaultwarden_rocket_address": "::ffff:127.0.0.1"},
                expect_pass=True,
            ),
            ProbeCase(
                "valid_ipv6_full",
                {
                    "vaultwarden_rocket_address": (
                        "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
                    )
                },
                expect_pass=True,
            ),
            ProbeCase(
                "http_domain_rejected",
                {"vaultwarden_domain": "http://vault.example.com"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_domain",),
            ),
            ProbeCase(
                "leading_dash_origin_rejected",
                {"vaultwarden_origin_domain": "-bad.example.com"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_origin_domain",),
            ),
            ProbeCase(
                "mismatched_subpath_rejected",
                {"vaultwarden_subpath": "/mismatch"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_subpath",),
            ),
            ProbeCase(
                "non_string_domain_with_subpath_rejected",
                {
                    "vaultwarden_domain": 123,
                    "vaultwarden_subpath": "/secret",
                },
                expect_pass=False,
                expected_errors=(
                    "Invalid vaultwarden_domain",
                    "Invalid vaultwarden_subpath",
                ),
            ),
            ProbeCase(
                "lowercase_extra_env_key_rejected",
                {"vaultwarden_extra_env": {"bad_key": "1"}},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_extra_env",),
            ),
            ProbeCase(
                "multiline_extra_env_value_rejected",
                {"vaultwarden_extra_env": {"GOOD_KEY": "a\nb"}},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_extra_env",),
            ),
            ProbeCase(
                "non_mapping_extra_env_rejected",
                {"vaultwarden_extra_env": ["SMTP_PORT=587"]},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_extra_env",),
            ),
            ProbeCase(
                "empty_certbot_email_rejected",
                {"vaultwarden_certbot_email": ""},
                expect_pass=False,
                expected_errors=(
                    "Invalid vaultwarden_certbot_email: required when "
                    "vaultwarden_certbot_enabled is true, must contain no "
                    "whitespace, and must not start with '-'.",
                ),
            ),
            ProbeCase(
                "leading_dash_certbot_email_rejected",
                {"vaultwarden_certbot_email": "-bad@example.com"},
                expect_pass=False,
                expected_errors=("must not start with '-'",),
            ),
            ProbeCase(
                "whitespace_certbot_email_rejected",
                {"vaultwarden_certbot_email": "a b@example.com"},
                expect_pass=False,
                expected_errors=("must contain no whitespace",),
            ),
            ProbeCase(
                "empty_rocket_address_rejected",
                {"vaultwarden_rocket_address": ""},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "leading_dash_rocket_address_rejected",
                {"vaultwarden_rocket_address": "-bad.host"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "newline_rocket_address_rejected",
                {"vaultwarden_rocket_address": "127.0.0.1\nEVIL=1"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "slash_rocket_address_rejected",
                {"vaultwarden_rocket_address": "127.0.0.1/path"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "non_string_rocket_address_rejected",
                {"vaultwarden_rocket_address": 127},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "bracketed_ipv6_loopback_rejected",
                {"vaultwarden_rocket_address": "[::1]"},
                expect_pass=False,
                expected_errors=(
                    "Invalid vaultwarden_rocket_address",
                    "without brackets or port",
                ),
            ),
            ProbeCase(
                "bracketed_ipv6_addr_rejected",
                {"vaultwarden_rocket_address": "[2001:db8::1]"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "ipv4_with_port_rejected",
                {"vaultwarden_rocket_address": "127.0.0.1:8000"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "hostname_with_port_rejected",
                {"vaultwarden_rocket_address": "localhost:8000"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "triple_colon_ipv6_rejected",
                {"vaultwarden_rocket_address": ":::"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "malformed_triple_colon_ipv6_rejected",
                {"vaultwarden_rocket_address": "2001:db8:::1"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "double_compression_ipv6_rejected",
                {"vaultwarden_rocket_address": "2001:db8::1::2"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "non_hex_ipv6_rejected",
                {"vaultwarden_rocket_address": "2001:db8:g::1"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "too_many_groups_ipv6_rejected",
                {"vaultwarden_rocket_address": "1:2:3:4:5:6:7:8:9"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "bad_ipv4_mapped_octet_rejected",
                {"vaultwarden_rocket_address": "::ffff:999.0.0.1"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_address",),
            ),
            ProbeCase(
                "bool_true_rocket_port_rejected",
                {"vaultwarden_rocket_port": True},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_port",),
            ),
            ProbeCase(
                "bool_false_rocket_port_rejected",
                {"vaultwarden_rocket_port": False},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_port",),
            ),
            ProbeCase(
                "zero_rocket_port_rejected",
                {"vaultwarden_rocket_port": 0},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_port",),
            ),
            ProbeCase(
                "zero_string_rocket_port_rejected",
                {"vaultwarden_rocket_port": "0"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_port",),
            ),
            ProbeCase(
                "overflow_rocket_port_rejected",
                {"vaultwarden_rocket_port": 65536},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_port",),
            ),
            ProbeCase(
                "float_rocket_port_rejected",
                {"vaultwarden_rocket_port": 8000.5},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_port",),
            ),
            ProbeCase(
                "non_digit_rocket_port_rejected",
                {"vaultwarden_rocket_port": "8000a"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_rocket_port",),
            ),
            ProbeCase(
                "bool_true_icon_redirect_code_rejected",
                {"vaultwarden_icon_redirect_code": True},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_icon_redirect_code",),
            ),
            ProbeCase(
                "bool_false_icon_redirect_code_rejected",
                {"vaultwarden_icon_redirect_code": False},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_icon_redirect_code",),
            ),
            ProbeCase(
                "invalid_int_icon_redirect_code_rejected",
                {"vaultwarden_icon_redirect_code": 303},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_icon_redirect_code",),
            ),
            ProbeCase(
                "invalid_string_icon_redirect_code_rejected",
                {"vaultwarden_icon_redirect_code": "200"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_icon_redirect_code",),
            ),
            ProbeCase(
                "float_icon_redirect_code_rejected",
                {"vaultwarden_icon_redirect_code": 302.0},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_icon_redirect_code",),
            ),
            ProbeCase(
                "non_digit_icon_redirect_code_rejected",
                {"vaultwarden_icon_redirect_code": "302a"},
                expect_pass=False,
                expected_errors=("Invalid vaultwarden_icon_redirect_code",),
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=[assert_task],
            base_vars=base_vars,
            cases=cases,
        )

    def test_configure_public_host_extraction_and_vhost_compat(self) -> None:
        cfg_tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(cfg_tasks, list)
        assert isinstance(vhost_tasks, list)
        derive_task = next(
            t
            for t in cfg_tasks
            if isinstance(t, dict)
            and t.get("name")
            == "Derive public hostname from vaultwarden_domain"
        )
        vhost_assert_task = vhost_tasks[0]
        base_vars = {
            "vaultwarden_origin_domain": "origin.example.com",
            "nginx_vhost_name": "vaultwarden",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": (
                "{{ [vaultwarden_origin_domain, "
                "_vaultwarden_public_host] | unique }}"
            ),
            "nginx_certbot_webroot": "/var/lib/certbot/webroot",
            "nginx_client_max_body_size": "525M",
            "nginx_trusted_proxies": [],
            "nginx_real_ip_header": "X-Forwarded-For",
            "nginx_proxy_read_timeout": "",
            "nginx_extra_location_config": [],
            "nginx_upstream": "http://127.0.0.1:8000",
            "nginx_upstream_keepalive": 16,
            "nginx_certbot_enabled": False,
            "nginx_certbot_email": "",
        }
        tasks = [
            derive_task,
            {
                "name": "Verify extracted hostname",
                "ansible.builtin.assert": {
                    "that": [
                        "_vaultwarden_public_host == 'vault.example.com'"
                    ]
                },
            },
            vhost_assert_task,
        ]
        cases = (
            ProbeCase(
                "root_domain",
                {
                    "vaultwarden_domain": "https://vault.example.com",
                    "nginx_subpath": "",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "port_and_subpath_domain",
                {
                    "vaultwarden_domain": (
                        "https://vault.example.com:8443/secret"
                    ),
                    "nginx_subpath": "/secret",
                },
                expect_pass=True,
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=tasks,
            base_vars=base_vars,
            cases=cases,
        )

    def test_configure_ipv6_upstream_formatting_and_vhost_compat(
        self,
    ) -> None:
        cfg_tasks = load_yaml(ROLE_DIR / "tasks" / "configure.yml")
        vhost_tasks = load_yaml(NGINX_ROLE_DIR / "tasks" / "vhost.yml")
        assert isinstance(cfg_tasks, list)
        assert isinstance(vhost_tasks, list)
        vhost_include = next(
            t
            for t in cfg_tasks
            if isinstance(t, dict)
            and t.get("ansible.builtin.include_role")
            == {"name": "nginx", "tasks_from": "vhost.yml"}
        )
        upstream_expr = vhost_include["vars"]["nginx_upstream"]
        vhost_assert_task = vhost_tasks[0]
        base_vars = {
            "vaultwarden_rocket_port": 8000,
            "nginx_vhost_name": "vaultwarden",
            "nginx_cert_domain": "origin.example.com",
            "nginx_server_names": ["origin.example.com"],
            "nginx_certbot_webroot": "/var/lib/certbot/webroot",
            "nginx_client_max_body_size": "525M",
            "nginx_trusted_proxies": [],
            "nginx_real_ip_header": "X-Forwarded-For",
            "nginx_proxy_read_timeout": "",
            "nginx_extra_location_config": [],
            "nginx_upstream_keepalive": 16,
            "nginx_subpath": "",
            "nginx_certbot_enabled": False,
            "nginx_certbot_email": "",
        }
        tasks = [
            {
                "name": "Compute Vaultwarden nginx_upstream",
                "ansible.builtin.set_fact": {
                    "nginx_upstream": upstream_expr,
                },
            },
            {
                "name": "Verify formatted nginx_upstream",
                "ansible.builtin.assert": {
                    "that": ["nginx_upstream == expected_upstream"]
                },
            },
            vhost_assert_task,
        ]
        cases = (
            ProbeCase(
                "ipv4_unbracketed",
                {
                    "vaultwarden_rocket_address": "127.0.0.1",
                    "expected_upstream": "http://127.0.0.1:8000",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_loopback_bracketed",
                {
                    "vaultwarden_rocket_address": "::1",
                    "expected_upstream": "http://[::1]:8000",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_compressed_bracketed",
                {
                    "vaultwarden_rocket_address": "2001:db8::1",
                    "expected_upstream": "http://[2001:db8::1]:8000",
                },
                expect_pass=True,
            ),
            ProbeCase(
                "ipv6_v4_mapped_bracketed",
                {
                    "vaultwarden_rocket_address": "::ffff:127.0.0.1",
                    "expected_upstream": "http://[::ffff:127.0.0.1]:8000",
                },
                expect_pass=True,
            ),
        )
        run_assertion_probe_batch(
            self,
            tasks=tasks,
            base_vars=base_vars,
            cases=cases,
        )


if __name__ == "__main__":
    unittest.main()
