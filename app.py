from flask import Flask, render_template, request, jsonify, send_file, session, redirect, url_for
from flask_cors import CORS
import pandas as pd
import re
import io
import base64
import plotly.express as px
from collections import Counter
from datetime import datetime
import json
import os

app = Flask(__name__)
app.secret_key = 'log-analyzer-secret'
CORS(app)

# Translations
TRANSLATIONS = {
    'en': {
        'title': 'Log Analyzer',
        'upload_title': 'Upload Log File',
        'upload_desc': 'Drag & drop or click to upload (.log, .txt)',
        'btn_choose': 'Choose File',
        'btn_analyze': 'Analyze',
        'btn_clear': 'Clear',
        'stats_total': 'Total Requests',
        'stats_unique': 'Unique IPs',
        'stats_bots': 'Bot Requests',
        'stats_errors': 'Errors (4xx/5xx)',
        'stats_suspicious': 'Suspicious IPs',
        'chart_status': 'Status Code Distribution',
        'chart_ips': 'Top 10 Active IPs',
        'chart_traffic': 'Daily Traffic',
        'table_detail': 'Log Details',
        'filter_ip': 'Filter IP...',
        'filter_url': 'Filter URL...',
        'filter_status': 'All Status',
        'filter_bot': 'All Traffic',
        'filter_bot_only': 'Bots Only',
        'filter_human_only': 'Human Only',
        'filter_attack': 'All Traffic',
        'filter_clean': 'Clean (No Attack)',
        'col_ip': 'IP',
        'col_time': 'Timestamp',
        'col_method': 'Method',
        'col_url': 'URL',
        'col_status': 'Status',
        'col_size': 'Size (bytes)',
        'col_bot': 'Bot',
        'col_attack': 'Attack',
        'msg_processing': 'Processing...',
        'msg_no_data': 'No data to export',
        'msg_upload_fail': 'Upload failed',
        'msg_no_file': 'No file uploaded',
        'msg_empty_name': 'Empty filename',
        'msg_invalid_data': 'No valid log data found'
    },
    'id': {
        'title': 'Penganalisis Log',
        'upload_title': 'Unggah Berkas Log',
        'upload_desc': 'Tarik & lepas atau klik untuk unggah (.log, .txt)',
        'btn_choose': 'Pilih Berkas',
        'btn_analyze': 'Analisis',
        'btn_clear': 'Hapus',
        'stats_total': 'Total Permintaan',
        'stats_unique': 'IP Unik',
        'stats_bots': 'Permintaan Bot',
        'stats_errors': 'Error (4xx/5xx)',
        'stats_suspicious': 'IP Mencurigakan',
        'chart_status': 'Distribusi Kode Status',
        'chart_ips': '10 IP Teraktif',
        'chart_traffic': 'Trafik Harian',
        'table_detail': 'Detail Log',
        'filter_ip': 'Filter IP...',
        'filter_url': 'Filter URL...',
        'filter_status': 'Semua Status',
        'filter_bot': 'Semua Trafik',
        'filter_bot_only': 'Hanya Bot',
        'filter_human_only': 'Hanya Manusia',
        'filter_attack': 'Semua Trafik',
        'filter_clean': 'Bersih (Tanpa Serangan)',
        'col_ip': 'IP',
        'col_time': 'Waktu',
        'col_method': 'Metode',
        'col_url': 'URL',
        'col_status': 'Status',
        'col_size': 'Ukuran (byte)',
        'col_bot': 'Bot',
        'col_attack': 'Serangan',
        'msg_processing': 'Memproses...',
        'msg_no_data': 'Tidak ada data untuk diekspor',
        'msg_upload_fail': 'Unggah gagal',
        'msg_no_file': 'Tidak ada berkas yang diunggah',
        'msg_empty_name': 'Nama berkas kosong',
        'msg_invalid_data': 'Data log tidak valid'
    }
}

# Regex untuk parsing log format Combined
LOG_PATTERN = re.compile(
    r'(\S+) - - \[(.*?)\] "(\S+) (\S+) HTTP/\S+" (\d+) (\d+) "(.*?)" "(.*?)"'
)

# Pola path yang mencurigakan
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
    df['attack_type'] = None
    def check_url(url):
        found = set()
        url_lower = url.lower()
        for path in SUSPICIOUS_PATHS:
            if path in url_lower:
                found.add('Suspicious')
                break
        for name, pattern in ATTACK_PATTERNS.items():
            if pattern.search(url):
                found.add(name)
        return found

    ip_groups = df.groupby('ip')
    for ip, group in ip_groups:
        attacks = set()
        if len(group[group['status_code'].isin([401, 403])]) >= 3:
            attacks.add('Bruteforce')
        if len(group[group['status_code'] == 404]) >= 5 or group['url'].nunique() >= 10:
            attacks.add('Scanning')
        for url in group['url']:
            attacks.update(check_url(url))
        if attacks:
            attack_str = ', '.join(sorted(attacks))
            df.loc[df['ip'] == ip, 'attack_type'] = attack_str
    return df

def parse_log_line(line):
    match = LOG_PATTERN.match(line.strip())
    if match:
        ip, timestamp, method, url, status, size, referer, agent = match.groups()
        try:
            dt = datetime.strptime(timestamp, '%d/%b/%Y:%H:%M:%S %z')
        except:
            dt = datetime.now()
        bot_name = None
        if 'Googlebot' in agent: bot_name = 'Googlebot'
        elif 'DotBot' in agent: bot_name = 'DotBot'
        elif 'Bingbot' in agent: bot_name = 'Bingbot'
        elif 'AhrefsBot' in agent: bot_name = 'AhrefsBot'
        elif 'SemrushBot' in agent: bot_name = 'SemrushBot'
        return {
            'ip': ip, 'timestamp': dt, 'method': method, 'url': url,
            'status_code': int(status), 'size': int(size) if size.isdigit() else 0,
            'referer': referer if referer != '-' else '', 'user_agent': agent,
            'bot_name': bot_name, 'is_bot': bot_name is not None
        }
    return None

def parse_log_file(file_stream):
    data = []
    file_stream.seek(0)
    # Read as text to avoid manual decode issues
    content = file_stream.read().decode('utf-8', errors='ignore')
    for line in content.splitlines():
        line_str = line.strip()
        if line_str:
            parsed = parse_log_line(line_str)
            if parsed: data.append(parsed)
    return pd.DataFrame(data)

@app.route('/')
def index():
    lang = session.get('lang', 'id')
    return render_template('index.html', t=TRANSLATIONS[lang], lang=lang)

@app.route('/set_lang/<lang>')
def set_lang(lang):
    if lang in TRANSLATIONS:
        session['lang'] = lang
    return redirect(request.referrer or url_for('index'))

@app.route('/upload', methods=['POST'])
def upload_file():
    lang = session.get('lang', 'id')
    t = TRANSLATIONS[lang]
    if 'file' not in request.files:
        return jsonify({'error': t['msg_no_file']}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': t['msg_empty_name']}), 400
    try:
        df = parse_log_file(file)
        if df.empty:
            return jsonify({'error': t['msg_invalid_data']}), 400
        df = detect_attacks(df)
        total_requests = len(df)
        unique_ips = df['ip'].nunique()
        top_ips = df['ip'].value_counts().head(10).to_dict()
        status_counts = df['status_code'].value_counts().to_dict()
        method_counts = df['method'].value_counts().to_dict()
        top_urls = df['url'].value_counts().head(10).to_dict()
        bot_stats = df[df['is_bot']]['bot_name'].value_counts().to_dict()
        attack_counts = df[df['attack_type'].notna()]['attack_type'].value_counts().to_dict()
        suspicious_ips_count = df[df['attack_type'].notna()]['ip'].nunique()
        
        # Charts
        fig_status = px.pie(names=list(status_counts.keys()), values=list(status_counts.values()), title=t['chart_status'])
        fig_status.update_layout(autosize=True, height=380, margin=dict(l=20, r=20, t=40, b=20))
        chart_status = fig_status.to_html(full_html=False, include_plotlyjs=False)

        top_ips_df = pd.DataFrame(list(top_ips.items()), columns=['IP', 'Count'])
        fig_ips = px.bar(top_ips_df, x='IP', y='Count', title=t['chart_ips'])
        fig_ips.update_layout(autosize=True, height=380, margin=dict(l=20, r=20, t=40, b=80))
        chart_ips = fig_ips.to_html(full_html=False, include_plotlyjs=False)

        df['date'] = df['timestamp'].dt.date
        daily_traffic = df.groupby('date').size().reset_index(name='count')
        fig_traffic = px.line(daily_traffic, x='date', y='count', title=t['chart_traffic'])
        fig_traffic.update_layout(autosize=True, height=380, margin=dict(l=20, r=20, t=40, b=40))
        chart_traffic = fig_traffic.to_html(full_html=False, include_plotlyjs=False)

        df_display = df.copy()
        df_display['timestamp'] = df_display['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        df_display = df_display[['ip', 'timestamp', 'method', 'url', 'status_code', 'size', 'bot_name', 'attack_type']]

        return jsonify({
            'success': True, 'total': total_requests, 'unique_ips': unique_ips,
            'suspicious_ips': suspicious_ips_count,
            'charts': {'status': chart_status, 'ips': chart_ips, 'traffic': chart_traffic},
            'data': df_display.to_dict(orient='records')
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/export/<format>', methods=['POST'])
def export_data(format):
    try:
        data = request.json.get('data', [])
        if not data: return jsonify({'error': 'Data empty'}), 400
        df = pd.DataFrame(data)
        if format == 'csv':
            output = io.StringIO()
            df.to_csv(output, index=False)
            output.seek(0)
            return send_file(io.BytesIO(output.getvalue().encode()), mimetype='text/csv', as_attachment=True, download_name='log_analysis.csv')
        elif format == 'xlsx':
            output = io.BytesIO()
            with pd.ExcelWriter(output, engine='openpyxl') as writer:
                df.to_excel(writer, index=False, sheet_name='Log Analysis')
            output.seek(0)
            return send_file(output, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', as_attachment=True, download_name='log_analysis.xlsx')
        elif format == 'json':
            return jsonify(df.to_dict(orient='records'))
        return jsonify({'error': 'Format not supported'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)