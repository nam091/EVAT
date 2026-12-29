from __future__ import annotations

from app.ingestors import ad, architecture, host_audit, k8s, nessus
from app.ingestors import network as network_module
from app.ingestors.registry import IngestorSpec, register_ingestor

register_ingestor(IngestorSpec("NESSUS", "Nessus + Compliance", nessus.detect, nessus.ingest))
register_ingestor(IngestorSpec("K8S", "Kubernetes manifests / live snapshot", k8s.detect, k8s.ingest))
register_ingestor(IngestorSpec("NETWORK", "Firewall / Network configuration", network_module.detect, network_module.ingest))
register_ingestor(IngestorSpec("AD", "BloodHound Active Directory", ad.detect, ad.ingest))
register_ingestor(IngestorSpec("ARCHITECTURE", "Architecture template", architecture.detect, architecture.ingest))
register_ingestor(IngestorSpec("HOST_AUDIT", "Host hardening audit (JSON/CSV)", host_audit.detect, host_audit.ingest))
