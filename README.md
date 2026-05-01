# Network Traffic Analyzer

Python CLI tool for analyzing PCAP files and detecting suspicious network activity.

## Features

- Packet inspection (IP source/destination)
- Top talkers detection
- Suspicious IP detection
- Burst traffic detection (possible scanning / attack behavior)
- Risk scoring per IP
- CSV report export

## Example Output

- Top Talkers
- External suspicious IPs
- Risk score classification (LOW / MEDIUM / HIGH)

## Requirements

- Python 3.x
- pyshark

## Installation

pip install pyshark

## Future Improvements

- Integration with SIEM tools (Splunk / ELK)
- Real-time packet capture analysis
- GeoIP enrichment for external IPs
- Alerting system

## Usage

```bash
python analyzer.py archivo.cap