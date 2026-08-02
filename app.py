from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS
import pandas as pd
import re
import io
import base64
import plotly.express as px
from collections import Counter
from datetime import datetime
import json

app = Flask(__name__)
CORS(app)

# Regex untuk parsing log format Combined
LOG_PATTERN = re.compile(
    r'(\S+) - - \[(.*?)\] "(\S+) (\S+) HTTP/\S+" (\d+) (\d+) "(.*?)" "(.*?)"'
)

# Pola path yang mencurigakan (indikasi scanning/exploit)
SUSPICIOUS_PATHS = [
    '/admin', '/wp-admin', '/wp-login', '/login', '/phpmyadmin',
    '/.env', '/config', '/backup', '/.git', '/xmlrpc.php',
    '/shell', '/cmd', '/exec', '/admin.php', '/administrator',
    '/.aws', '/.ssh', '/server-status', '/cgi-bin', '/debug',
    '/test', '/api/', '/console', '/manager', '/vendor',
    '/wp-content/plugins', '/wp-content/themes', '/includes',
    '/modules', '/setup', '/install', '/.htaccess', '/db',
    '/database', '/sql', '/mysql', '/pma', '/panel', '/cpanel'
]

# Pola serangan SQL Injection & XSS
ATTACK_PATTERNS = {
    'SQL Injection': re.compile(r"union\s+select|select\s+.*\s+from|insert\s+into|delete\s+from|update\s+.*\s+set|drop\s+table|sleep\(|benchmark\(|' OR '1'='1", re.I),
    'XSS': re.compile(r"<script.*?>|javascript:|onerror=|onload=|alert\(", re.I),
    'Path Traversal': re.compile(r"\.\.\/|\.\.\\", re.I)
}


def detect_attacks(df):
    """Deteksi pola serangan (Bruteforce, Scanning, SQLi, XSS, Path Traversal) dari IP"""
    df['attack_type'] = None

    # Pre-check URL patterns for efficiency
    def check_url(url):
        found = set()
        url_lower = url.lower()
        
        # 1. Suspicious Paths
        for path in SUSPICIOUS_PATHS:
            if path in url_lower:
                found.add('Suspicious')
                break
        
        # 2. SQLi, XSS, Traversal
        for name, pattern in ATTACK_PATTERNS.items():
            if pattern.search(url):
                found.add(name)
        
        return found

    # Analisis per IP
    ip_groups = df.groupby('ip')

    for ip, group in ip_groups:
        attacks = set()

        # 1. Bruteforce: banyak request 401/403
        if len(group[group['status_code'].isin([401, 403])]) >= 3:
            attacks.add('Bruteforce')

        # 2. Scanning: banyak 404 atau URL unik
        if len(group[group['status_code'] == 404]) >= 5 or group['url'].nunique() >= 10:
            attacks.add('Scanning')

        # 3. Payload analysis
        for url in group['url']:
            attacks.update(check_url(url))

        # Tandai semua baris dari IP ini
        if attacks:
            attack_str = ', '.join(sorted(attacks))
            df.loc[df['ip'] == ip, 'attack_type'] = attack_str

    return df

def parse_log_line(line):
    """Parse satu baris log menjadi dictionary"""
    match = LOG_PATTERN.match(line.strip())
    if match:
        ip, timestamp, method, url, status, size, referer, agent = match.groups()
        
        # Parse timestamp
        try:
            dt = datetime.strptime(timestamp, '%d/%b/%Y:%H:%M:%S %z')
        except:
            dt = datetime.now()
        
        # Deteksi bot
        bot_name = None
        if 'Googlebot' in agent:
            bot_name = 'Googlebot'
        elif 'DotBot' in agent:
            bot_name = 'DotBot'
        elif 'Bingbot' in agent:
            bot_name = 'Bingbot'
        elif 'AhrefsBot' in agent:
            bot_name = 'AhrefsBot'
        elif 'SemrushBot' in agent:
            bot_name = 'SemrushBot'
        
        return {
            'ip': ip,
            'timestamp': dt,
            'method': method,
            'url': url,
            'status_code': int(status),
            'size': int(size) if size.isdigit() else 0,
            'referer': referer if referer != '-' else '',
            'user_agent': agent,
            'bot_name': bot_name,
            'is_bot': bot_name is not None
        }
    return None

def parse_log_file(file_stream):
    """Parse seluruh isi file log dengan efisien dari stream"""
    data = []
    # Reset stream ke awal
    file_stream.seek(0)
    
    for line in file_stream:
        line_str = line.decode('utf-8').strip()
        if line_str:
            parsed = parse_log_line(line_str)
            if parsed:
                data.append(parsed)
    
    return pd.DataFrame(data)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return jsonify({'error': 'Tidak ada file yang diupload'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'Nama file kosong'}), 400
    
    try:
        # Gunakan iterator untuk menghemat memori
        df = parse_log_file(file)
        
        if df.empty:
            return jsonify({'error': 'Tidak ada data log yang valid'}), 400
        
        # Deteksi serangan
        df = detect_attacks(df)
        
        # Simpan data di session (sederhana, untuk demo)
        # Dalam production, simpan di cache/redis
        data_json = df.to_json(orient='records', date_format='iso')
        
        # Statistik
        total_requests = len(df)
        unique_ips = df['ip'].nunique()
        top_ips = df['ip'].value_counts().head(10).to_dict()
        
        status_counts = df['status_code'].value_counts().to_dict()
        method_counts = df['method'].value_counts().to_dict()
        
        # Top URLs
        top_urls = df['url'].value_counts().head(10).to_dict()
        
        # Bot stats
        bot_stats = df[df['is_bot']]['bot_name'].value_counts().to_dict()
        
        # Attack stats
        attack_counts = df[df['attack_type'].notna()]['attack_type'].value_counts().to_dict()
        suspicious_ips_count = df[df['attack_type'].notna()]['ip'].nunique()
        attack_summary = {}
        # Termasuk jenis serangan baru dalam ringkasan
        for atk_type in ['Bruteforce', 'Scanning', 'Suspicious', 'SQL Injection', 'XSS', 'Path Traversal']:
            mask = df['attack_type'].notna() & df['attack_type'].str.contains(atk_type, na=False)
            count = mask.sum()
            if count > 0:
                attack_summary[atk_type] = int(count)
        
        # Chart: Status Code Distribution
        fig_status = px.pie(
            names=list(status_counts.keys()),
            values=list(status_counts.values()),
            title='Distribusi Status Code'
        )
        fig_status.update_layout(
            autosize=True,
            height=380,
            margin=dict(l=20, r=20, t=40, b=20)
        )
        fig_status.update_traces(textposition='inside', textinfo='percent+label')
        chart_status = fig_status.to_html(full_html=False, include_plotlyjs=False)

        # Chart: Top IPs
        top_ips_df = pd.DataFrame(list(top_ips.items()), columns=['IP', 'Count'])
        fig_ips = px.bar(top_ips_df, x='IP', y='Count', title='Top 10 IP Teraktif')
        fig_ips.update_layout(
            autosize=True,
            height=380,
            margin=dict(l=20, r=20, t=40, b=80),
            xaxis=dict(tickangle=-45, automargin=True),
            yaxis=dict(automargin=True)
        )
        chart_ips = fig_ips.to_html(full_html=False, include_plotlyjs=False)

        # Chart: Traffic over time
        df['date'] = df['timestamp'].dt.date
        daily_traffic = df.groupby('date').size().reset_index(name='count')
        fig_traffic = px.line(
            daily_traffic,
            x='date',
            y='count',
            title='Traffic Harian'
        )
        fig_traffic.update_layout(
            autosize=True,
            height=380,
            margin=dict(l=20, r=20, t=40, b=40)
        )
        chart_traffic = fig_traffic.to_html(full_html=False, include_plotlyjs=False)

        # Konversi untuk tabel
        df_display = df.copy()
        df_display['timestamp'] = df_display['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        df_display = df_display[['ip', 'timestamp', 'method', 'url', 'status_code', 'size', 'bot_name', 'attack_type']]

        return jsonify({
            'success': True,
            'total': total_requests,
            'unique_ips': unique_ips,
            'suspicious_ips': suspicious_ips_count,
            'stats': {
                'top_ips': top_ips,
                'top_urls': top_urls,
                'status_counts': status_counts,
                'method_counts': method_counts,
                'bot_stats': bot_stats,
                'attack_counts': attack_counts,
                'attack_summary': attack_summary
            },
            'charts': {
                'status': chart_status,
                'ips': chart_ips,
                'traffic': chart_traffic
            },
            'data': df_display.to_dict(orient='records')
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/export/<format>', methods=['POST'])
def export_data(format):
    """Export data ke CSV, JSON, atau XLSX"""
    try:
        data = request.json.get('data', [])
        if not data:
            return jsonify({'error': 'Data kosong'}), 400
            
        df = pd.DataFrame(data)
        
        if format == 'csv':
            output = io.StringIO()
            df.to_csv(output, index=False)
            output.seek(0)
            return send_file(
                io.BytesIO(output.getvalue().encode()),
                mimetype='text/csv',
                as_attachment=True,
                download_name='log_analysis.csv'
            )
        elif format == 'xlsx':
            output = io.BytesIO()
            with pd.ExcelWriter(output, engine='openpyxl') as writer:
                df.to_excel(writer, index=False, sheet_name='Log Analysis')
            output.seek(0)
            return send_file(
                output,
                mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                as_attachment=True,
                download_name='log_analysis.xlsx'
            )
        elif format == 'json':
            return jsonify(df.to_dict(orient='records'))
        else:
            return jsonify({'error': 'Format tidak didukung'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)