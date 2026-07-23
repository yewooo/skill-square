from __future__ import annotations

from typing import Annotated

from fastapi import Depends, HTTPException

from backend.auth import Identity, get_identity


def require_admin(
    identity: Annotated[Identity, Depends(get_identity)],
) -> Identity:
    if identity.role != "admin":
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return identity


__all__ = ["require_admin"]
