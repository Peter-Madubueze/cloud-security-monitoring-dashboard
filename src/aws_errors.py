"""Helpers for interpreting botocore client errors."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError


def error_code(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", "ClientError"))
    return exc.__class__.__name__


def error_message(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Message", str(exc)))
    return str(exc)


def is_error_code(exc: BaseException, *codes: str) -> bool:
    return error_code(exc) in codes


def client_error(code: str, message: str, operation: str) -> ClientError:
    payload: dict[str, Any] = {"Error": {"Code": code, "Message": message}}
    return ClientError(payload, operation)
