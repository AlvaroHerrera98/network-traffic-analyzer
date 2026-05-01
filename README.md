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

## Install dependencies

pip install pyshark

## Usage

```bash
python analyzer.py archivo.cap