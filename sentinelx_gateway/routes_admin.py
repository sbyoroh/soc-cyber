"""Whitelist and active Redis block administration routes."""
from fastapi import Depends, Query

from sentinelx_gateway.schemas import WhitelistIP


def install_admin_routes(
    app,
    authenticate,
    *,
    redis_store,
    store,
    save_event,
):
    @app.get(
        "/whitelist/list",
        dependencies=[Depends(authenticate)],
    )
    def whitelist_list():
        return {"whitelist": store.list_whitelist()}

    @app.post(
        "/whitelist/add",
        dependencies=[Depends(authenticate)],
    )
    def whitelist_add(data: WhitelistIP):
        changed = store.add_whitelist(data.ip_address)
        recorded = save_event(
            "Admin",
            data.ip_address,
            None,
            {
                "decision": (
                    "WhitelistAdded"
                    if changed
                    else "WhitelistAlreadyPresent"
                ),
                "detection_mode": "admin",
                "cached": False,
            },
        )
        return {
            "message": (
                "IP added" if changed else "IP was already present"
            ),
            "event_recorded": recorded,
        }

    @app.post(
        "/whitelist/remove",
        dependencies=[Depends(authenticate)],
    )
    def whitelist_remove(data: WhitelistIP):
        changed = store.remove_whitelist(data.ip_address)
        recorded = save_event(
            "Admin",
            data.ip_address,
            None,
            {
                "decision": (
                    "WhitelistRemoved"
                    if changed
                    else "WhitelistNotPresent"
                ),
                "detection_mode": "admin",
                "cached": False,
            },
        )
        return {
            "message": (
                "IP removed" if changed else "IP was not present"
            ),
            "event_recorded": recorded,
        }

    @app.get("/blacklist", dependencies=[Depends(authenticate)])
    def list_blacklist(limit: int = Query(default=200, ge=1, le=500)):
        prefix = redis_store.key("blacklist:ip:")
        keys = redis_store.scan("blacklist:ip:*", limit=limit)
        ttls = redis_store.ttls(keys)
        ips = [
            {
                "ip_address": key[len(prefix):],
                "remaining_seconds": max(0, int(ttl)),
            }
            for key, ttl in zip(keys, ttls)
            if key.startswith(prefix)
        ]
        ips.sort(key=lambda item: item["remaining_seconds"], reverse=True)
        return {
            "ips": ips,
            "count": len(ips),
            "blocked_tokens": len(redis_store.scan("blacklist:token:*")),
        }

    @app.post("/blacklist/remove", dependencies=[Depends(authenticate)])
    def blacklist_remove(data: WhitelistIP):
        changed = bool(
            redis_store.call(
                "delete",
                redis_store.key(f"blacklist:ip:{data.ip_address}"),
            )
        )
        recorded = save_event(
            "Admin",
            data.ip_address,
            None,
            {
                "decision": (
                    "IpUnblocked" if changed else "IpNotBlocked"
                ),
                "detection_mode": "admin",
                "cached": False,
            },
        )
        return {
            "message": "IP unblocked" if changed else "IP was not blocked",
            "event_recorded": recorded,
        }

    return {
        "whitelist_list": whitelist_list,
        "whitelist_add": whitelist_add,
        "whitelist_remove": whitelist_remove,
        "list_blacklist": list_blacklist,
        "blacklist_remove": blacklist_remove,
    }
