from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', extra='ignore')
    database_url: str = 'postgresql+psycopg://security:security_local@localhost:5432/security'
    secret_key: str = ''
    environment: str = 'development'
    web_origin: str = 'http://localhost:5173'
    api_origin: str = 'https://tinymagiq-api.onrender.com'
    manager_email: str = 'admintinymagiq@gmail.com'
    # Temporary workspace mode: email entry creates a session without an OTP.
    # Restore this to false when email verification is ready for production.
    email_only_login: bool = True
    smtp_host: str = ''
    smtp_port: int = 1025
    smtp_username: str = ''
    smtp_password: str = ''
    smtp_starttls: bool = False
    dev_email_mode: str = 'console'
    mail_from: str = 'security@tinymagiq.com'
    private_dir: str = 'private'
    evidence_retention_days: int = 90
    session_hours: int = 8
    helpers_dir: str = '../helpers'
    windows_helper_exe: str = 'desktop/releases/Tinymagiq_revised_exe.exe'
    windows_helper_url: str = ''
    macos_helper_dmg: str = 'desktop/releases/TinyMagiqSecurityCheck.dmg'
    android_helper_apk: str = 'mobile/companion/releases/TinyMagiqSecurityCheck-android-preview.apk'
    ios_helper_ipa: str = 'mobile/companion/releases/TinyMagiqSecurityCheck-ios-preview.ipa'

    @property
    def secure_cookies(self):
        return self.environment == 'production'

    def validate_environment(self):
        if self.environment == 'production' and self.dev_email_mode == 'console':
            raise RuntimeError('Console email mode is development-only. Configure SMTP for production.')
        if self.dev_email_mode not in ('console', 'smtp'):
            raise RuntimeError('DEV_EMAIL_MODE must be console or smtp.')


@lru_cache
def settings():
    value = Settings()
    if len(value.secret_key) < 32:
        raise RuntimeError('Set SECRET_KEY to a random secret of at least 32 characters.')
    if value.environment == 'production' and not value.web_origin.startswith('https://'):
        raise RuntimeError('Production WEB_ORIGIN must use HTTPS.')
    return value
