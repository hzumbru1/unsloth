# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Executor install surfaces: this installation's role, identity and, later, its grants."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from auth.authentication import get_current_subject
from core.executor.identity import node_identity
from utils.install_role import get_install_role, set_install_role

router = APIRouter()


class RoleResponse(BaseModel):
    role: str


class IdentityResponse(BaseModel):
    install_id: str
    public_key: str
    role: str


class RolePayload(BaseModel):
    role: Literal["main", "node"]


@router.get("/role", response_model = RoleResponse)
def read_role(_current_subject: str = Depends(get_current_subject)):
    """This installation's role; ``main`` when it has never been set."""

    return {"role": get_install_role()}


@router.put("/role", response_model = RoleResponse)
def update_role(
    payload: RolePayload,
    _current_subject: str = Depends(get_current_subject),
):
    """Set this installation's role; the store writes it atomically and privately."""

    try:
        role = set_install_role(payload.role)
    except ValueError as exc:
        raise HTTPException(status_code = 400, detail = str(exc)) from exc
    return {"role": role}


@router.get("/identity", response_model = IdentityResponse)
def read_identity(_current_subject: str = Depends(get_current_subject)):
    """This installation's public identity; the private key never leaves the machine."""

    try:
        identity = node_identity()
    except RuntimeError as exc:
        raise HTTPException(status_code = 500, detail = str(exc)) from exc
    return {
        "install_id": identity.install_id,
        "public_key": identity.public_key_b64,
        "role": get_install_role(),
    }
