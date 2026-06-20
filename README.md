# Log Analyzer

A web-based log file analyzer built with Flask. Upload Apache/Nginx combined format log files and get instant visual analytics including status code distribution, top IPs, daily traffic charts, and bot detection.

## Features

- **Log Parsing** - Parses Apache/Nginx combined log format (CLF)
- **Interactive Charts** - Status code pie chart, top IPs bar chart, daily traffic line chart (powered by Plotly)
- **Bot Detection** - Automatically detects Googlebot, Bingbot, AhrefsBot, SemrushBot, and DotBot
- **Data Export** - Export filtered data to CSV or JSON format
- **Responsive UI** - Mobile-friendly design with DataTables and real-time filtering
- **Docker Support** - Ready to run with Docker Compose

## Tech Stack

- **Backend:** Python 3.11, Flask, Pandas, Plotly
- **Frontend:** Bootstrap 5, DataTables, Plotly.js, Font Awesome
- **Container:** Docker, Docker Compose

## Prerequisites

- Docker and Docker Compose installed on your system
- Or Python 3.11+ and pip for local development

## Quick Start with Docker

```bash
# Clone the repository
git clone <repo-url>
cd log-analyzer

# Build and run
docker compose up -d --build

# Access the application
open http://localhost:3010
```

## Local Development Setup

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt

# Run the application
python app.py

# Access the application
open http://localhost:5000
```

## Usage

1. Open the application in your browser
2. Upload a log file in Apache/Nginx combined format (.log or .txt) via drag-and-drop or file picker
3. View analytics:
   - **Stats Cards** - Total requests, unique IPs, bot requests, error count
   - **Status Code Distribution** - Pie chart of HTTP status codes
   - **Top IPs** - Bar chart of the 10 most active IPs
   - **Daily Traffic** - Line chart of requests over time
   - **Log Table** - Searchable, filterable table with all log entries
4. Use filters to narrow down results by IP, URL, status code, or bot/human traffic
5. Export filtered data via CSV or JSON

## Log Format

The application expects logs in the standard Apache/Nginx combined log format:

```
127.0.0.1 - - [10/Jun/2026:08:12:30 +0000] "GET /index.html HTTP/1.1" 200 2326 "https://referer.com" "Mozilla/5.0 ..."
```

## Project Structure

```
log-analyzer/
├── app.py                 # Flask application (routes, parsing, chart generation)
├── Dockerfile             # Docker image definition
├── docker-compose.yml     # Docker Compose configuration
├── requirements.txt       # Python dependencies
├── static/
│   └── style.css          # Responsive styles
├── templates/
│   └── index.html         # Main UI template
├── uploads/               # Upload directory (mounted volume)
└── logs/                  # Log files directory (mounted volume)
```

## API Endpoints

| Method | Endpoint       | Description                   |
| ------ | -------------- | ----------------------------- |
| GET    | `/`            | Render main page              |
| POST   | `/upload`      | Upload and analyze a log file |
| POST   | `/export/csv`  | Export data as CSV            |
| POST   | `/export/json` | Export data as JSON           |

## Environment Variables

| Variable           | Default    | Description                           |
| ------------------ | ---------- | ------------------------------------- |
| `FLASK_ENV`        | production | Flask environment mode                |
| `PYTHONUNBUFFERED` | 1          | Force Python stdout/stderr unbuffered |

## Troubleshooting

**Container keeps restarting:**
Ensure `numpy` version is compatible with `pandas` in `requirements.txt`. Rebuild with `--no-cache`:

```bash
docker compose build --no-cache
docker compose up -d
```

**Charts look misaligned or overlapping:**
The charts use Plotly with `autosize=True` and adaptive sizing. Resize the browser window to trigger automatic re-layout.

## License

MIT
