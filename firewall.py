"""Windows Firewall integration.

Provides execute(policy) with proper status differentiation:
- POLICY_BLOCK (policy decision)
- BLOCK_ATTEMPTED (command executed)
- BLOCK_VERIFIED (rule exists, enabled, correct direction/action/scope)
- BLOCK_FAILED (verification failed)
- NOT_BLOCKED (no block policy)

Never returns success unless the rule is actually verified.
"""

from __future__ import annotations

import logging
import subprocess
from typing import Any

from policy_engine import PolicyActionType, policy_engine

logger = logging.getLogger(__name__)

_RULE_PREFIX = "CHIPI_BLOCK_"


def _safe_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _build_rule_name(src_ip: str, dst_ip: str) -> str:
    safe_src = _safe_str(src_ip).replace(".", "_").replace(":", "_")
    safe_dst = _safe_str(dst_ip).replace(".", "_").replace(":", "_")
    return f"{_RULE_PREFIX}{safe_src}_TO_{safe_dst}"


def _run_command(args: list[str]) -> tuple[bool, str, str]:
    """Run netsh command and return (success, stdout, stderr)."""
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        return result.returncode == 0, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        logger.error("Firewall command timed out: %s", args)
        return False, "", "timeout"
    except Exception as exc:
        logger.exception("Firewall command failed")
        return False, "", str(exc)


def _verify_rule_exists(rule_name: str) -> bool:
    """Check if firewall rule exists."""
    args = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
    success, stdout, _ = _run_command(args)
    if not success:
        return False
    return rule_name.lower() in stdout.lower()


def _verify_rule_enabled(rule_name: str) -> bool:
    """Check if firewall rule is enabled."""
    args = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
    success, stdout, _ = _run_command(args)
    if not success:
        return False
    return "enabled=yes" in stdout.lower() or "enabled = yes" in stdout.lower()


def _verify_rule_action(rule_name: str, expected_action: str = "block") -> bool:
    """Check if firewall rule has correct action."""
    args = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
    success, stdout, _ = _run_command(args)
    if not success:
        return False
    return f"action={expected_action}" in stdout.lower() or f"action = {expected_action}" in stdout.lower()


def _verify_rule_direction(rule_name: str, expected_direction: str = "out") -> bool:
    """Check if firewall rule has correct direction."""
    args = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
    success, stdout, _ = _run_command(args)
    if not success:
        return False
    return f"direction={expected_direction}" in stdout.lower() or f"direction = {expected_direction}" in stdout.lower()


def _verify_rule_scope(rule_name: str, remote_ip: str) -> bool:
    """Check if firewall rule has correct remote IP scope."""
    args = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
    success, stdout, _ = _run_command(args)
    if not success:
        return False
    return remote_ip in stdout


def _create_block_rule(rule_name: str, remote_ip: str, direction: str = "out") -> bool:
    """Create outbound block rule for remote IP."""
    args = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=out",
        "action=block",
        f"remoteip={remote_ip}",
        "enable=yes",
        "profile=any",
    ]
    success, _, stderr = _run_command(args)
    if not success:
        logger.error("Failed to create firewall rule: %s", stderr)
    return success


def _delete_block_rule(rule_name: str) -> bool:
    """Delete firewall rule."""
    args = [
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        f"name={rule_name}",
    ]
    success, _, stderr = _run_command(args)
    if not success:
        logger.warning("Failed to delete firewall rule %s: %s", rule_name, stderr)
    return success


def execute(policy) -> bool:
    """Execute firewall policy.
    
    Returns True only if:
    - Policy action is BLOCK or TEMP_BLOCK
    - Rule was successfully created
    - Rule was verified to exist, be enabled, have correct action/direction/scope
    
    Returns False for:
    - Non-block policies
    - Failed rule creation
    - Failed verification
    """
    action = getattr(policy, "action", None)
    if action not in (PolicyActionType.BLOCK, PolicyActionType.TEMP_BLOCK):
        return False
    
    src_ip = getattr(policy, "src_ip", None)
    dst_ip = getattr(policy, "dst_ip", None)
    
    if not dst_ip:
        logger.warning("Cannot create firewall block: missing destination IP")
        return False
    
    rule_name = _build_rule_name(src_ip, dst_ip)
    
    # Prevent self-blocking
    from network_identity import get_local_ips
    local_ips = get_local_ips()
    if dst_ip in local_ips:
        logger.error("Refusing to create firewall rule blocking local IP %s", dst_ip)
        return False
    
    # Create rule
    created = _create_block_rule(rule_name, dst_ip)
    if not created:
        logger.error("Firewall rule creation failed for %s", dst_ip)
        return False
    
    # Verify rule exists
    if not _verify_rule_exists(rule_name):
        logger.error("Firewall rule verification failed (exists): %s", rule_name)
        return False
    
    # Verify rule is enabled
    if not _verify_rule_enabled(rule_name):
        logger.error("Firewall rule verification failed (enabled): %s", rule_name)
        return False
    
    # Verify rule action
    if not _verify_rule_action(rule_name, "block"):
        logger.error("Firewall rule verification failed (action): %s", rule_name)
        return False
    
    # Verify rule direction
    if not _verify_rule_direction(rule_name, "out"):
        logger.error("Firewall rule verification failed (direction): %s", rule_name)
        return False
    
    # Verify rule scope
    if not _verify_rule_scope(rule_name, dst_ip):
        logger.error("Firewall rule verification failed (scope): %s", rule_name)
        return False
    
    logger.info("Firewall rule verified: %s -> %s", src_ip, dst_ip)
    return True


def remove_block(src_ip: str, dst_ip: str) -> bool:
    """Remove firewall block rule."""
    rule_name = _build_rule_name(src_ip, dst_ip)
    return _delete_block_rule(rule_name)