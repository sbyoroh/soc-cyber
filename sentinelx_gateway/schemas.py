"""Validated request schemas for the SentinelX gateway."""
import ipaddress

from pydantic import AliasChoices, BaseModel, Field, field_validator


class NetworkInput(BaseModel):
    ip_address: str
    spkts: int = Field(ge=0, le=10**12)
    sbytes: int = Field(ge=0, le=10**12)
    rate: float = Field(ge=0, le=10**12, allow_inf_nan=False)

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value):
        return str(ipaddress.ip_address(value.strip()))


class IdentityInput(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    token: str = Field(min_length=16, max_length=4096)
    ip_address: str | None = None
    login_hour: float = Field(default=12, ge=0, lt=24, allow_inf_nan=False)
    ip_rotations: int = Field(default=0, ge=0)
    request_rate: float = Field(
        default=10,
        ge=0,
        allow_inf_nan=False,
        validation_alias=AliasChoices("request_rate", "access_velocity"),
    )
    failed_attempts: int = Field(default=0, ge=0)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value):
        cleaned = value.strip()
        if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("Invalid username.")
        return cleaned

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value):
        if value is None:
            return None
        return str(ipaddress.ip_address(value.strip()))


class SensorReading(NetworkInput):
    event_id: str = Field(min_length=16, max_length=64)
    window_seconds: float = Field(gt=0, le=86400, allow_inf_nan=False)


class WhitelistIP(BaseModel):
    ip_address: str

    @field_validator("ip_address")
    @classmethod
    def normalize_ip(cls, value):
        return str(ipaddress.ip_address(value.strip()))
