from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

findings = [
    {
        "rule_id": "FW-001",
        "title": "SSH allowed from all IPv4 addresses",
        "resource": "default-allow-ssh",
        "port": 22,
        "protocol": "TCP",
        "source": "0.0.0.0/0",
        "section": "3.6",
        "query": (
            "Google Cloud VPC firewall ingress SSH "
            "TCP port 22 source 0.0.0.0/0 "
            "restrict SSH access from internet CIS 3.6"
        )
    },
    {
        "rule_id": "FW-002",
        "title": "RDP allowed from all IPv4 addresses",
        "resource": "default-allow-rdp",
        "port": 3389,
        "protocol": "TCP",
        "source": "0.0.0.0/0",
        "section": "3.7",
        "query": (
            "Google Cloud VPC firewall ingress RDP "
            "TCP port 3389 source 0.0.0.0/0 "
            "restrict RDP access from internet CIS 3.7"
        )
    }
]

for finding in findings:

    print("\n" + "=" * 75)
    print(f"FINDING: {finding['rule_id']}")

    results = retriever.search(
        query=finding["query"],
        top_k=5,
        source_type="CIS Google Cloud Benchmark"
    )

    if finding["port"] == 22:
        service = "SSH"
    else:
        service = "RDP"

    explanation = f"""
FINDING: {finding['title']}

1. Finding meaning

The firewall rule {finding['resource']} permits
{service} traffic using {finding['protocol']} port
{finding['port']}.

2. Observed evidence

Source range: {finding['source']}
Protocol: {finding['protocol']}
Port: {finding['port']}

The source range 0.0.0.0/0 represents all IPv4
source addresses.

3. Potential security impact

The rule permits matching ingress traffic from any
IPv4 source. This increases the network attack surface.

The available evidence does not establish whether a
VM is attached, whether the service is listening,
whether a destination is reachable, or whether
unauthorized access has occurred.

4. Documented guidance

CIS Google Cloud Platform Foundation Benchmark
v5.0.1, section {finding['section']}, recommends
restricting {service} access from the Internet.

The documented remediation is to change the firewall
source IP ranges to specific approved IP ranges.

5. Evidence limitations

This finding alone does not establish successful
access, compromise, data exposure, or the existence
of an affected VM.
"""

    print(explanation)

    print("RETRIEVED CIS SOURCES:")

    for result in results:
        print(
            result["citation"],
            "| distance:",
            round(result["distance"], 4)
        )

    print("RETRIEVAL COUNT:", len(results))

print("\nDETERMINISTIC FIREWALL EXPLANATION TEST COMPLETED")
