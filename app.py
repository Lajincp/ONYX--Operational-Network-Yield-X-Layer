from flask import Flask, render_template, request, send_file, redirect, url_for, flash, session, jsonify
import os
import json
from werkzeug.utils import secure_filename
from modules.crypto import encrypt_message, decrypt_message
from modules.stego import hide_data, extract_data, detect_stego
from modules.monitor import monitor
import uuid

app = Flask(__name__)
app.secret_key = os.urandom(24)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB limit

# Ensure upload folder exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@app.route('/')
def dashboard():
    logs = monitor.get_logs(20)
    risk_level = monitor.get_risk_level()
    risk_score = monitor.risk_score
    return render_template('index.html', logs=logs, risk_level=risk_level, risk_score=risk_score)

@app.route('/transfer', methods=['GET', 'POST'])
def transfer():
    if monitor.is_locked:
        flash("SYSTEM IS IN LOCKDOWN. File transfers are disabled for security.", "danger")
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        action = request.form.get('action')
        password = request.form.get('password')
        
        if 'image' not in request.files:
            flash("No image uploaded", "danger")
            return redirect(request.url)
            
        file = request.files['image']
        if file.filename == '':
            flash("No selected file", "danger")
            return redirect(request.url)
            
        filename = secure_filename(file.filename)
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], f"input_{uuid.uuid4()}_{filename}")
        file.save(input_path)

        if action == 'encrypt':
            secret_text = request.form.get('secret_text')
            try:
                encrypted_text = encrypt_message(secret_text, password)
                output_filename = f"stego_{filename}"
                output_path = os.path.join(app.config['UPLOAD_FOLDER'], output_filename)
                hide_data(input_path, encrypted_text, output_path)
                
                monitor.log_event("ENCRYPTION", f"Hidden data in {filename}", 5)
                return send_file(output_path, as_attachment=True)
            except Exception as e:
                flash(f"Error: {str(e)}", "danger")
                
        elif action == 'decrypt':
            try:
                # Detection check first
                is_stego, msg = detect_stego(input_path)
                if is_stego:
                    monitor.log_event("DETECTION", f"Steganography detected in {filename}", 30)
                
                hidden_data = extract_data(input_path)
                if not hidden_data:
                    flash("No hidden data found in image.", "warning")
                    return redirect(request.url)
                
                decrypted_text = decrypt_message(hidden_data, password)
                monitor.log_event("DECRYPTION", f"Successfully decrypted data from {filename}", -5)
                return render_template('transfer.html', decrypted_text=decrypted_text)
            except ValueError:
                monitor.log_event("SECURITY_ALERT", f"Failed decryption attempt on {filename} (Wrong Key)", 20)
                flash("Incorrect decryption key!", "danger")
            except Exception as e:
                flash(f"Error: {str(e)}", "danger")
                
    return render_template('transfer.html')

@app.route('/pentest')
def pentest():
    return render_template('pentest.html')

@app.route('/api/simulate/brute-force')
def simulate_brute_force():
    for i in range(5):
        monitor.log_event("PENTEST", f"Brute force attempt {i+1} on /login", 10)
    return jsonify({"status": "success", "message": "Brute force simulation triggered"})

@app.route('/api/simulate/unauthorized')
def simulate_unauthorized():
    monitor.log_event("SECURITY_ALERT", "Unauthorized attempt to access /admin-panel", 50)
    return jsonify({"status": "success", "message": "Unauthorized access simulation triggered"})

@app.route('/generate-report')
def generate_report():
    events = monitor.get_high_risk_events()
    report_content = "ADAPTIVE STEGANOGRAPHIC SECURITY SYSTEM - INCIDENT REPORT\n"
    report_content += "="*60 + "\n\n"
    for event in events:
        report_content += f"[{event['timestamp']}] {event['event_type']}\n"
        report_content += f"Description: {event['description']}\n"
        report_content += f"Impact: +{event['risk_impact']} | Cumulative: {event['cumulative_risk']}\n"
        report_content += "-"*40 + "\n"
        
    report_path = os.path.join(app.config['UPLOAD_FOLDER'], "incident_report.txt")
    with open(report_path, 'w') as f:
        f.write(report_content)
        
    return send_file(report_path, as_attachment=True)

@app.route('/admin/config')
def honeypot():
    monitor.log_event("CRITICAL_ALARM", "HONEYPOT TRIGGERED: Unauthorized access to /admin/config", 100)
    return render_template('honeypot.html'), 403

@app.route('/reset-risk')
def reset_risk():
    monitor.reset_risk()
    # Also clear the log file content (keep empty list)
    with open(monitor.log_file, 'w') as f:
        json.dump([], f)
    flash("System risk and logs have been reset.", "success")
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    app.run(debug=True)
