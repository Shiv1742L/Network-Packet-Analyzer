
from datetime import datetime
from collections import Counter
import pandas as pd


def generate_csv_report(packets):
    df = pd.DataFrame(packets)
    return df.to_csv(index=False)


def generate_text_report(packets):
    total_packets = len(packets)
    total_bytes = sum(p["Size (Bytes)"] for p in packets)

    protocol_counts = Counter(
        p["Protocol"] for p in packets
    )

    source_counts = Counter(
        p["Source IP"] for p in packets
    )

    report = []

    report.append("NETWORK TRAFFIC ANALYSIS REPORT")
    report.append("=" * 40)
    report.append(
        "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

    report.append("\nNETWORK SUMMARY")
    report.append("-" * 40)
    report.append(f"Total Packets: {total_packets}")
    report.append(f"Total Data: {total_bytes} bytes")
    report.append(f"Unique Source IPs: {len(source_counts)}")

    report.append("\nPROTOCOL DISTRIBUTION")
    report.append("-" * 40)

    if protocol_counts:
        for protocol, count in protocol_counts.items():
            report.append(f"{protocol}: {count} packets")
    else:
        report.append("No protocol data available.")

    report.append("\nSECURITY ANALYSIS")
    report.append("-" * 40)

    alerts = []

    if total_packets > 15:
        alerts.append(
            f"High traffic activity: {total_packets} packets captured."
        )

    for source, count in source_counts.items():
        if count > 8:
            alerts.append(
                f"Repeated packet activity from {source}: {count} packets."
            )

    if alerts:
        for alert in alerts:
            report.append("ALERT: " + alert)
    else:
        report.append("No configured alert thresholds were triggered.")

    report.append("\nEND OF REPORT")

    return "\n".join(report)
