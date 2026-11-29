"""
Replace ONLY the existing `process_packet` method inside the
AIIDPSApplication class in your original full app.py with this version.

This is not a complete app.py replacement.

It requires the imports and objects already present in the original full
CHIPI project:
    import time
    from scapy.layers.inet import IP, TCP, UDP
    import detect
    import risk_engine
    from policy_engine import PolicyActionType, policy_engine
    from firewall import execute
    from dashboard_state import (
        record_block,
        record_detection,
        record_incident as record_dashboard_incident,
        record_live_traffic,
        record_policy,
        record_risk_entry,
    )
    from incident_manager import incident_manager
    from connection_tracker import connection_tracker

Purpose:
  1. Show any packet that touches a registered endpoint in Live Traffic.
  2. Support outbound and inbound traffic visibility / normalized flows.
  3. Keep attack detection, risk, policy, firewall, incidents, and alerts
     INBOUND ONLY (destination equals registered protected IP).
  4. Keep legitimate replies to locally initiated traffic normal.
"""


def process_packet(self, packet):
    self.record_packet_received()
    self.last_packet_for_capture = packet

    try:
        from scapy.layers.inet import IP, TCP, UDP

        # IP is required for endpoint ownership and direction decisions.
        if not packet.haslayer(IP):
            self.record_packet_processed()
            return

        ip_layer = packet[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)

        src_port = None
        dst_port = None
        proto = int(getattr(packet, "proto", 0))

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            proto = 6
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            proto = 17

        # -------------------------------------------------------------------
        # 1. Endpoint traffic-visibility gate.
        #    A Live Traffic record is allowed for BOTH directions.
        # -------------------------------------------------------------------
        protected_ips = set(self.endpoint_registry.active_protected_ips())

        if not protected_ips:
            self.record_packet_processed()
            return

        source_is_protected = src_ip in protected_ips
        destination_is_protected = dst_ip in protected_ips

        if not (source_is_protected or destination_is_protected):
            self.record_packet_processed()
            return

        # A packet between two protected endpoints is unusual in a
        # single-machine deployment, but direction is kept deterministic.
        direction = "INBOUND" if destination_is_protected else "OUTBOUND"
        protected_ip = dst_ip if destination_is_protected else src_ip

        local_ips = set(get_local_ips())

        # Keep connection state for correct legitimate-response recognition.
        connection_tracker.record_packet(
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            proto=proto,
            local_ips=local_ips,
        )

        is_legitimate_response = connection_tracker.is_legitimate_response(
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            proto=proto,
            local_ips=local_ips,
        )

        # Always record endpoint-touching traffic for the live dashboard.
        # This makes the Network Flows page work because it uses this feed.
        traffic_record = {
            "timestamp": time.time(),
            "source_ip": src_ip,
            "source_port": src_port,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": proto,
            "direction": direction,
            "protected_ip": protected_ip,
            "classification": "NORMAL",
            "attack_type": None,
            "severity": "NORMAL",
            "is_attack": False,
            "ai_score": None,
            "anomaly_score": None,
            "detection_method": (
                "connection_context"
                if is_legitimate_response
                else "traffic_visibility"
            ),
            "is_legitimate_response": is_legitimate_response,
        }
        record_live_traffic(traffic_record)

        # Optionally record endpoint-touching packets into a user-owned
        # active capture session. This preserves original capture-session
        # behavior when a user has started a session.
        try:
            visibility_detection = SimpleNamespace(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
                packet_size=len(packet),
                is_attack=False,
                attack_type=None,
                ai_score=None,
                anomaly_score=None,
                detection_method="traffic_visibility",
                detected_by=[],
            )
            self.record_to_capture_sessions(visibility_detection)
        except Exception:
            logger.exception("Capture-session visibility recording failed")

        # -------------------------------------------------------------------
        # 2. IDS/IPS security decision gate.
        #    Only INBOUND traffic is eligible for attack detection.
        # -------------------------------------------------------------------
        if direction != "INBOUND":
            self.record_packet_processed()
            return

        # Legitimate responses from a local request are visible above but do
        # not enter IDS/IPS incident, policy, alert, or firewall processing.
        if is_legitimate_response:
            self.record_packet_processed()
            return

        # -------------------------------------------------------------------
        # 3. Inbound detection, risk, policy, firewall, and incident flow.
        # -------------------------------------------------------------------
        detection = detect.classify(packet)
        if detection is None:
            self.record_packet_processed()
            return

        # Attach the canonical endpoint context for downstream consumers.
        detection.protected_ip = protected_ip
        detection.direction = "INBOUND"
        detection.is_legitimate_response = False

        detection_data = detection.to_dict()
        detection_data["protected_ip"] = protected_ip
        detection_data["direction"] = "INBOUND"
        detection_data["source_port"] = src_port
        detection_data["destination_port"] = dst_port
        detection_data["severity"] = (
            "NORMAL" if not detection.is_attack else "UNKNOWN"
        )

        self.record_detection()
        record_detection(detection_data)

        # Do NOT call record_live_traffic(detection_data) here. The packet was
        # already entered into the live traffic feed above, avoiding duplicate
        # rows for each inbound packet.

        # Benign inbound traffic is now visible but creates no incident.
        if not detection.is_attack:
            self.record_packet_processed()
            return

        protected_match = self.resolve_protected_match(src_ip, dst_ip)
        protected_endpoint_id = getattr(protected_match, "endpoint_id", None)
        owner_user_id = getattr(protected_match, "owner_user_id", None)

        self.publish_event(
            "detection.attack",
            source_ip=src_ip,
            destination_ip=dst_ip,
            protected_ip=protected_ip,
            protected_endpoint_id=protected_endpoint_id,
            owner_user_id=owner_user_id,
            attack_type=getattr(detection, "attack_type", None),
            ai_confidence=getattr(detection, "ai_score", None),
            anomaly_score=getattr(detection, "anomaly_score", None),
            detection_method=getattr(detection, "detection_method", "none"),
            detection_methods=list(getattr(detection, "detected_by", None) or []),
            protocol=getattr(detection, "protocol", proto),
            packet_size=getattr(detection, "packet_size", len(packet)),
        )

        risk = risk_engine.assess(detection)
        if risk is None:
            self.record_packet_processed()
            return

        severity = (
            getattr(getattr(risk, "risk_level", None), "value", "UNKNOWN")
            or "UNKNOWN"
        )

        # Persist/display a real risk point only after actual assessment.
        try:
            record_risk_entry(
                source_ip=src_ip,
                destination_ip=dst_ip,
                risk_score=getattr(risk, "risk_score", 0.0),
                risk_level=severity,
                protected_ip=protected_ip,
            )
        except Exception:
            logger.exception("Risk-history dashboard recording failed")

        self.publish_event(
            "risk.assessed",
            source_ip=src_ip,
            destination_ip=dst_ip,
            protected_ip=protected_ip,
            owner_user_id=owner_user_id,
            attack_type=getattr(detection, "attack_type", None),
            risk_score=getattr(risk, "risk_score", None),
            severity=severity,
            threat_intel_score=getattr(risk, "threat_intel_score", 0.0),
            behavior_score=getattr(risk, "behavior_score", 0.0),
            asset_criticality=getattr(risk, "asset_criticality", "MEDIUM"),
            detection_method=getattr(risk, "detection_method", "none"),
            anomaly_score=getattr(risk, "anomaly_score", None),
        )

        incident, created = incident_manager.ingest_detection(
            source_ip=src_ip,
            attack_type=getattr(detection, "attack_type", None) or "Unknown",
            destination_ip=dst_ip,
            protocol=getattr(detection, "protocol", proto),
            destination_port=dst_port,
            severity=severity,
            risk_score=getattr(risk, "risk_score", None),
            ai_confidence=getattr(detection, "ai_score", None),
            detection_methods=getattr(detection, "detected_by", None),
            anomaly_score=getattr(detection, "anomaly_score", None),
            detection_method=getattr(detection, "detection_method", "none"),
            protected_ip=protected_ip,
            protected_endpoint_id=protected_endpoint_id,
            owner_user_id=owner_user_id,
        )

        self.record_incident(created)
        incident_dict = incident.to_dict()
        record_dashboard_incident(incident_dict)

        self.publish_event(
            "incident.created" if created else "incident.updated",
            **incident_dict,
        )

        policy = policy_engine.evaluate(risk, detection=detection)
        if policy is None:
            self.record_packet_processed()
            return

        record_policy(detection_data, risk.to_dict(), policy.to_dict())

        policy_action = (
            getattr(getattr(policy, "action", None), "value", "UNKNOWN")
            or "UNKNOWN"
        )

        self.publish_event(
            "policy.evaluated",
            incident_id=incident.incident_id,
            source_ip=src_ip,
            destination_ip=dst_ip,
            protected_ip=protected_ip,
            owner_user_id=owner_user_id,
            action=policy_action,
            duration_seconds=getattr(policy, "duration_seconds", 0),
            detection_method=getattr(detection, "detection_method", "none"),
            anomaly_score=getattr(detection, "anomaly_score", None),
        )

        # IMPORTANT:
        # execute(policy) must report a true execution result only. A policy
        # decision alone is not a verified Windows Firewall block.
        executed = execute(policy)
        firewall_status = (
            "BLOCK ATTEMPTED"
            if executed
            and policy.action in (PolicyActionType.BLOCK, PolicyActionType.TEMP_BLOCK)
            else "NOT BLOCKED"
        )

        incident_manager.update_outcome(
            incident.incident_id,
            severity=severity,
            risk_score=getattr(risk, "risk_score", None),
            policy_action=policy_action,
            firewall_status=firewall_status,
        )

        self.publish_event(
            "firewall.action",
            incident_id=incident.incident_id,
            source_ip=src_ip,
            destination_ip=dst_ip,
            protected_ip=protected_ip,
            owner_user_id=owner_user_id,
            action=policy_action,
            status=firewall_status,
            executed=bool(executed),
            detection_method=getattr(detection, "detection_method", "none"),
            anomaly_score=getattr(detection, "anomaly_score", None),
        )

        if (
            executed
            and policy.action in (PolicyActionType.BLOCK, PolicyActionType.TEMP_BLOCK)
        ):
            record_block(detection_data, policy.to_dict())

        # Alert routing is determined by protected endpoint ownership inside
        # the backend, never by a frontend-supplied email address.
        if incident_manager.should_send_alert(incident.incident_id):
            delivered = incident_email_notifier.notify(
                protected_ip=protected_ip,
                severity=severity,
                incident=incident_dict,
                policy_action=policy_action,
                firewall_status=firewall_status,
            )

            if delivered:
                incident_manager.mark_alert_sent(incident.incident_id)
                self.publish_event(
                    "alert.sent",
                    incident_id=incident.incident_id,
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    protected_ip=protected_ip,
                    owner_user_id=owner_user_id,
                    severity=severity,
                )

        self.log_event(
            detection,
            risk,
            policy,
            executed,
            incident.incident_id,
            created,
        )

        self.record_packet_processed()

    except Exception as exc:
        self.record_processing_failure(exc)
