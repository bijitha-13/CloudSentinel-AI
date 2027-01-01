import logging
from typing import Literal
from fastapi import Depends
from api.core.permissions import require_permission

from fastapi import APIRouter, HTTPException, Query

from api.services.asset_service import discover_assets

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/assets", tags=["Assets"])

AssetType = Literal[
    "storage.googleapis.com/Bucket",
    "compute.googleapis.com/Instance",
    "compute.googleapis.com/Network",
    "compute.googleapis.com/Subnetwork",
    "compute.googleapis.com/Firewall",
]


@router.get("")
def get_assets(
    asset_type: AssetType | None = Query(
        default=None,
        description="Optional GCP asset type filter",
    ),
    current_user: dict = Depends(require_permission("assets.read")),
):
    try:
        return discover_assets(asset_type=asset_type)
    except Exception:
        logger.exception("Cloud asset discovery failed.")
        raise HTTPException(
            status_code=502,
            detail="Cloud asset discovery failed.",
        )