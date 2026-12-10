# Nero Wire Python SDK (`nerowire`)

Zero-dependency Python client for the Nero Wire REST API v1.

## Quick Example

```python
from nerowire import NeroWire

wire = NeroWire("http://127.0.0.1:7878")
lab = wire.create_lab(name="network-test", mode="simulation")

client = lab.create_node(name="client", node_type="computer", address="10.0.1.2/24")
server = lab.create_node(name="server", node_type="server", address="10.0.1.10/24")

lab.connect(client, server, latency="50ms", bandwidth="100mbps")
lab.start()

result = lab.benchmark(source=client, target=server)
print(result)

lab.stop()
```
