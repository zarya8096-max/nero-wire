"""Typed HTTP client for the Nero Wire REST API v1."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union


class NeroWireError(RuntimeError):
    """Raised when the Nero Wire REST API returns an error response."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"[{status} {code}] {message}")
        self.status = status
        self.code = code
        self.message = message


@dataclass
class NodeHandle:
    """Reference to a node created inside a Nero Wire lab."""

    id: str
    node_type: str
    lab: "Lab"
    interfaces: List[Dict[str, Any]]

    def exec(self, command: str) -> Dict[str, Any]:
        """Run a command inside this node's isolated console."""
        return self.lab.exec(self.id, command)

    def inspect(self) -> Dict[str, Any]:
        """Inspect interfaces, routes, firewall rules, and live metrics."""
        return self.lab.inspect_node(self.id)

    def add_route(
        self,
        destination: str,
        gateway: Optional[str] = None,
        interface: Optional[str] = None,
        metric: int = 100,
    ) -> Dict[str, Any]:
        return self.lab.add_route(self.id, destination, gateway=gateway, interface=interface, metric=metric)

    def add_firewall_rule(
        self,
        rule_id: str,
        action: str = "deny",
        chain: str = "forward",
        protocol: str = "any",
        src_cidr: Optional[str] = None,
        dst_cidr: Optional[str] = None,
        dst_port: Optional[int] = None,
        priority: int = 100,
    ) -> Dict[str, Any]:
        return self.lab.add_firewall_rule(
            self.id,
            rule_id=rule_id,
            action=action,
            chain=chain,
            protocol=protocol,
            src_cidr=src_cidr,
            dst_cidr=dst_cidr,
            dst_port=dst_port,
            priority=priority,
        )


class NeroWire:
    """Main Nero Wire API client."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:7878",
        token: Optional[str] = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        raw_response: bool = False,
    ) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data: Optional[bytes] = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                if raw_response:
                    return raw
                text = raw.decode("utf-8")
                return json.loads(text) if text.strip() else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(err_body).get("error", {})
                code = parsed.get("code", "http_error")
                msg = parsed.get("message", err_body)
            except Exception:
                code = "http_error"
                msg = err_body
            raise NeroWireError(exc.code, code, msg) from exc

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/health")

    def capabilities(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/capabilities")

    def list_labs(self) -> List[Dict[str, Any]]:
        return self._request("GET", "/api/v1/labs").get("labs", [])

    def create_lab(
        self,
        name: str = "network-test",
        mode: str = "simulation",
        seed: int = 42,
        description: str = "",
        yaml: Optional[str] = None,
        lab_id: Optional[str] = None,
    ) -> "Lab":
        payload: Dict[str, Any] = {
            "name": name,
            "mode": mode,
            "seed": seed,
            "description": description,
        }
        if yaml is not None:
            payload["yaml"] = yaml
        if lab_id is not None:
            payload["id"] = lab_id
        info = self._request("POST", "/api/v1/labs", payload)
        return Lab(client=self, lab_id=info["id"], info=info)

    def get_lab(self, lab_id: str) -> "Lab":
        data = self._request("GET", f"/api/v1/labs/{urllib.parse.quote(lab_id)}")
        return Lab(client=self, lab_id=lab_id, info=data["info"])


class Lab:
    """Handle to a specific Nero Wire lab."""

    def __init__(self, client: NeroWire, lab_id: str, info: Dict[str, Any]) -> None:
        self.client = client
        self.id = lab_id
        self.info = info
        self._auto_ip_counter = 2
        self._link_counter = 1

    def _p(self, suffix: str = "") -> str:
        return f"/api/v1/labs/{urllib.parse.quote(self.id)}{suffix}"

    def create_node(
        self,
        name: str,
        node_type: str = "computer",
        address: Optional[str] = None,
        interfaces: Optional[List[Dict[str, Any]]] = None,
        services: Optional[List[Dict[str, Any]]] = None,
    ) -> NodeHandle:
        if interfaces is None:
            if address is None:
                # Auto-assign sequential IP in 10.100.0.0/24 when caller omits explicit IP
                address = f"10.100.0.{self._auto_ip_counter}/24"
                self._auto_ip_counter += 1
            interfaces = [{"name": "eth0", "address": address}]
        payload: Dict[str, Any] = {
            "id": name,
            "name": name,
            "type": node_type,
            "interfaces": interfaces,
            "services": services or [],
        }
        created = self.client._request("POST", self._p("/nodes"), payload)
        return NodeHandle(
            id=created["id"],
            node_type=created.get("type", node_type),
            lab=self,
            interfaces=created.get("interfaces", []),
        )

    def remove_node(self, node: Union[str, NodeHandle]) -> Dict[str, Any]:
        nid = node.id if isinstance(node, NodeHandle) else node
        return self.client._request("DELETE", self._p(f"/nodes/{urllib.parse.quote(nid)}"))

    def connect(
        self,
        source: Union[str, NodeHandle],
        target: Union[str, NodeHandle],
        source_interface: str = "eth0",
        target_interface: str = "eth0",
        link_id: Optional[str] = None,
        latency: str = "10ms",
        bandwidth: str = "100mbps",
        jitter: Optional[str] = None,
        packet_loss: Optional[str] = None,
        mtu: Optional[int] = None,
    ) -> Dict[str, Any]:
        src_id = source.id if isinstance(source, NodeHandle) else source
        dst_id = target.id if isinstance(target, NodeHandle) else target
        lid = link_id or f"link-{self._link_counter:02d}"
        self._link_counter += 1
        payload: Dict[str, Any] = {
            "id": lid,
            "source": f"{src_id}:{source_interface}",
            "target": f"{dst_id}:{target_interface}",
            "latency": latency,
            "bandwidth": bandwidth,
        }
        if jitter:
            payload["jitter"] = jitter
        if packet_loss:
            payload["packet_loss"] = packet_loss
        if mtu is not None:
            payload["mtu"] = mtu
        return self.client._request("POST", self._p("/links"), payload)

    def set_link_conditions(self, link_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self.client._request("PATCH", self._p(f"/links/{urllib.parse.quote(link_id)}"), kwargs)

    def add_route(
        self,
        node: Union[str, NodeHandle],
        destination: str,
        gateway: Optional[str] = None,
        interface: Optional[str] = None,
        metric: int = 100,
    ) -> Dict[str, Any]:
        nid = node.id if isinstance(node, NodeHandle) else node
        payload: Dict[str, Any] = {"destination": destination, "metric": metric}
        if gateway:
            payload["gateway"] = gateway
        if interface:
            payload["interface"] = interface
        return self.client._request("POST", self._p(f"/nodes/{urllib.parse.quote(nid)}/routes"), payload)

    def add_firewall_rule(
        self,
        node: Union[str, NodeHandle],
        rule_id: str,
        action: str = "deny",
        chain: str = "forward",
        protocol: str = "any",
        src_cidr: Optional[str] = None,
        dst_cidr: Optional[str] = None,
        dst_port: Optional[int] = None,
        priority: int = 100,
    ) -> Dict[str, Any]:
        nid = node.id if isinstance(node, NodeHandle) else node
        payload: Dict[str, Any] = {
            "id": rule_id,
            "chain": chain,
            "action": action,
            "protocol": protocol,
            "priority": priority,
            "stateful": True,
            "enabled": True,
        }
        if src_cidr:
            payload["src_cidr"] = src_cidr
        if dst_cidr:
            payload["dst_cidr"] = dst_cidr
        if dst_port is not None:
            payload["dst_port"] = dst_port
        return self.client._request("POST", self._p(f"/nodes/{urllib.parse.quote(nid)}/firewall"), payload)

    def validate(self) -> Dict[str, Any]:
        return self.client._request("POST", self._p("/validate"), {})

    def start(self) -> Dict[str, Any]:
        self.info = self.client._request("POST", self._p("/start"), {})
        return self.info

    def stop(self) -> Dict[str, Any]:
        self.info = self.client._request("POST", self._p("/stop"), {})
        return self.info

    def delete(self) -> Dict[str, Any]:
        return self.client._request("DELETE", self._p())

    def inspect_node(self, node: Union[str, NodeHandle]) -> Dict[str, Any]:
        nid = node.id if isinstance(node, NodeHandle) else node
        return self.client._request("GET", self._p(f"/nodes/{urllib.parse.quote(nid)}"))

    def exec(self, node: Union[str, NodeHandle], command: str) -> Dict[str, Any]:
        nid = node.id if isinstance(node, NodeHandle) else node
        return self.client._request("POST", self._p(f"/nodes/{urllib.parse.quote(nid)}/exec"), {"command": command})

    def ping(self, source: Union[str, NodeHandle], target: Union[str, NodeHandle], count: int = 4) -> Dict[str, Any]:
        s = source.id if isinstance(source, NodeHandle) else source
        t = target.id if isinstance(target, NodeHandle) else target
        return self.client._request("POST", self._p("/ping"), {"source_node": s, "target": t, "count": count})

    def benchmark(
        self,
        source: Union[str, NodeHandle],
        target: Union[str, NodeHandle],
        iterations: int = 20,
        payload_bytes: int = 1200,
        http_port: Optional[int] = None,
    ) -> Dict[str, Any]:
        s = source.id if isinstance(source, NodeHandle) else source
        t = target.id if isinstance(target, NodeHandle) else target
        payload: Dict[str, Any] = {
            "source_node": s,
            "target": t,
            "iterations": iterations,
            "payload_bytes": payload_bytes,
        }
        if http_port is not None:
            payload["http_port"] = http_port
        return self.client._request("POST", self._p("/benchmark"), payload)

    def diagnose(
        self,
        source: Optional[Union[str, NodeHandle]] = None,
        target: Optional[Union[str, NodeHandle]] = None,
        protocol: str = "icmp",
        dst_port: Optional[int] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"protocol": protocol}
        if source is not None:
            payload["source_node"] = source.id if isinstance(source, NodeHandle) else source
        if target is not None:
            payload["destination"] = target.id if isinstance(target, NodeHandle) else target
        if dst_port is not None:
            payload["dst_port"] = dst_port
        return self.client._request("POST", self._p("/diagnose"), payload)

    def run_chaos(self, yaml_scenario: str) -> Dict[str, Any]:
        return self.client._request("POST", self._p("/chaos"), {"yaml": yaml_scenario})

    def query_packets(self, filter_expr: str = "", offset: int = 0, limit: int = 50) -> Dict[str, Any]:
        qs = urllib.parse.urlencode({"filter": filter_expr, "offset": offset, "limit": limit})
        return self.client._request("GET", self._p(f"/packets?{qs}"))

    def metrics(self) -> Dict[str, Any]:
        return self.client._request("GET", self._p("/metrics"))

    def create_snapshot(self, label: str = "sdk-snapshot", kind: str = "simulation_runtime") -> Dict[str, Any]:
        return self.client._request("POST", self._p("/snapshots"), {"label": label, "kind": kind})

    def restore_snapshot(self, snapshot_id: str) -> Dict[str, Any]:
        return self.client._request("POST", self._p(f"/snapshots/{urllib.parse.quote(snapshot_id)}/restore"), {})

    def export_report(self, fmt: str = "markdown") -> str:
        raw = self.client._request("GET", self._p(f"/report?format={urllib.parse.quote(fmt)}"), raw_response=True)
        return raw.decode("utf-8")
