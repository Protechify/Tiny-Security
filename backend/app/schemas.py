from datetime import datetime
from typing import Literal
from uuid import UUID
from pydantic import BaseModel, EmailStr, Field, ConfigDict, field_validator
from .rules import PLATFORMS, DEFINITIONS, PLATFORM_CHECKS, AUTO_CHECKS


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class EmailInput(Strict):
    email: EmailStr


class VerifyInput(EmailInput):
    code: str = Field(pattern=r'^\d{6}$')


class InviteInput(EmailInput):
    name: str = Field(min_length=1, max_length=100)

    @field_validator('email')
    @classmethod
    def company_email_only(cls, value):
        if not str(value).lower().endswith('@tinymagiq.com'):
            raise ValueError('Employees must use a @tinymagiq.com email address.')
        if str(value).lower() == 'admin@tinymagiq.com':
            raise ValueError('This email is reserved for the manager.')
        return value


class DeviceInput(Strict):
    name: str = Field(min_length=1, max_length=100)
    platform: str
    model: str = Field(default='', max_length=120)

    @field_validator('platform')
    @classmethod
    def platform_allowed(cls, value):
        if value not in PLATFORMS:
            raise ValueError('Unsupported device category')
        return value


class PairInput(Strict):
    code: str = Field(min_length=6, max_length=6, pattern=r'^[A-Za-z0-9]{6}$')
    platform: Literal['windows', 'macos', 'android', 'ios', 'apple_watch', 'wear_os']


class ProgressInput(Strict):
    check_id: str


class CheckJobInput(Strict):
    check_ids: list[str] | None = Field(default=None, min_length=1, max_length=5)


class FixJobInput(Strict):
    check_ids: list[str] = Field(min_length=1, max_length=4)


class UpdateScheduleInput(Strict):
    start_at: datetime
    restart_mode: Literal['ask', 'scheduled'] = 'ask'


class Observation(Strict):
    check_id: str
    observed: dict = Field(default_factory=dict)
    error_code: str = Field(default='', max_length=60, pattern=r'^[a-z_]*$')
    checked_at: datetime | None = None


class SubmitInput(Strict):
    collected_at: datetime
    helper_version: str = Field(min_length=1, max_length=100)
    results: list[Observation] = Field(min_length=1, max_length=20)


class DesktopRunInput(SubmitInput):
    client_run_id: UUID
    rule_id: UUID


class UpdateWorkflowInput(Strict):
    client_job_id: UUID
    revision: int = Field(ge=1, le=10000000)
    mode: Literal['update', 'restart']
    status: Literal['scheduled','searching','checking_restart','downloading','installing','completed','cancelled','failed','manual_action','missed','interrupted','restart_cancelled','waiting_for_restart','restart_warning','restart_requested']
    start_at: datetime
    created_at: datetime
    reported_at: datetime
    allow_restart: bool
    percent: int = Field(ge=0, le=100)
    message: str = Field(default='', max_length=180)
    cancel_requested: bool = False


class ReviewInput(Strict):
    decision: Literal['accepted', 'rejected']
    reason: str = Field(min_length=3, max_length=500)


class HelpInput(Strict):
    message: str = Field(min_length=3, max_length=2000)


class HelpUpdate(Strict):
    status: Literal['open', 'in_progress', 'resolved']
    response: str = Field(default='', max_length=2000)


class CheckRule(Strict):
    condition: Literal['defender', 'firewall', 'bitlocker', 'filevault', 'mac_firewall', 'updates', 'screen_lock', 'os_version', 'security_patch', 'confirmed', 'firmware']
    freshness_days: int = Field(ge=1, le=365)
    required: bool = True
    accepted_sources: list[Literal['automatic', 'confirmation', 'screenshot']] = Field(min_length=1, max_length=3)
    review_required: bool = True
    max_signature_age_days: int = Field(default=7, ge=1, le=30)


class RulesInput(Strict):
    label: str = Field(min_length=3, max_length=120)
    platforms: dict[str, dict[str, CheckRule]]

    @field_validator('platforms')
    @classmethod
    def valid_rules(cls, platforms):
        if set(platforms) != set(PLATFORMS):
            raise ValueError('Include every device category')
        conditions = {'defender': 'defender', 'firewall': 'firewall', 'bitlocker': 'bitlocker', 'filevault': 'filevault', 'mac_firewall': 'mac_firewall', 'firmware': 'firmware', 'screen_lock': 'confirmed', 'updates': 'confirmed', 'os_version': 'os_version', 'security_patch': 'security_patch'}
        for platform, checks in platforms.items():
            if len(checks) > len(DEFINITIONS):
                raise ValueError('Too many checks')
            for key, rule in checks.items():
                expected = key if platform == 'windows' and key in ('screen_lock', 'updates') else conditions.get(key)
                if key not in PLATFORM_CHECKS[platform] or expected is None or rule.condition != expected:
                    raise ValueError('Check and condition must match a supported definition')
                if 'automatic' in rule.accepted_sources and key not in AUTO_CHECKS.get(platform, []):
                    raise ValueError('Automatic collection is not implemented for this platform and check')
        return platforms


class FirmwareInput(Strict):
    model: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=80)
    source_url: str = Field(max_length=500)
    verified_at: datetime

    @field_validator('source_url')
    @classmethod
    def apple_source(cls, value):
        from urllib.parse import urlparse
        url = urlparse(value)
        if url.scheme != 'https' or url.hostname not in ('support.apple.com', 'www.apple.com') or url.username or url.password:
            raise ValueError('Use an official HTTPS Apple support URL')
        return value
