# app.py
from flask import Flask, request, jsonify
from flask_cors import CORS
from datetime import datetime, timedelta
import jwt
import hashlib
import sqlite3
import os

app = Flask(__name__)
CORS(app, origins=["http://localhost:3000"])  # Adjust for your frontend URL

# Secret key for JWT - in production, use a secure random key
app.config['SECRET_KEY'] = 'your-secret-key-here-change-in-production'

# In-memory database setup (for demo purposes)
def init_db():
    conn = sqlite3.connect('hkid_appointment.db')
    c = conn.cursor()
    
    # Create users table
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE NOT NULL,
                  password_hash TEXT NOT NULL,
                  full_name TEXT NOT NULL,
                  email TEXT NOT NULL)''')
    
    # Create appointments table
    c.execute('''CREATE TABLE IF NOT EXISTS appointments
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER NOT NULL,
                  appointment_date TEXT NOT NULL,
                  appointment_time TEXT NOT NULL,
                  purpose TEXT NOT NULL,
                  status TEXT DEFAULT 'pending',
                  FOREIGN KEY (user_id) REFERENCES users (id))''')
    
    # Insert demo user (password: demo123)
    password_hash = hashlib.sha256('demo123'.encode()).hexdigest()
    try:
        c.execute("INSERT INTO users (username, password_hash, full_name, email) VALUES (?, ?, ?, ?)",
                  ('demo', password_hash, 'Demo User', 'demo@example.com'))
    except sqlite3.IntegrityError:
        pass  # User already exists
    
    conn.commit()
    conn.close()

init_db()

# Helper function to verify password
def verify_password(stored_password, provided_password):
    return stored_password == hashlib.sha256(provided_password.encode()).hexdigest()

# JWT token required decorator
def token_required(f):
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({'message': 'Token is missing!'}), 401
        
        try:
            # Remove 'Bearer ' prefix if present
            if token.startswith('Bearer '):
                token = token[7:]
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            conn = sqlite3.connect('hkid_appointment.db')
            c = conn.cursor()
            c.execute("SELECT * FROM users WHERE id=?", (data['user_id'],))
            current_user = c.fetchone()
            conn.close()
        except:
            return jsonify({'message': 'Token is invalid!'}), 401
        
        return f(current_user, *args, **kwargs)
    
    decorated.__name__ = f.__name__
    return decorated

# Routes
@app.route('/api/login', methods=['POST'])
def login():
    auth = request.get_json()
    
    if not auth or not auth.get('username') or not auth.get('password'):
        return jsonify({'message': 'Could not verify'}), 401
    
    conn = sqlite3.connect('hkid_appointment.db')
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username=?", (auth['username'],))
    user = c.fetchone()
    conn.close()
    
    if not user or not verify_password(user[2], auth['password']):
        return jsonify({'message': 'Invalid credentials!'}), 401
    
    token = jwt.encode({
        'user_id': user[0],
        'exp': datetime.utcnow() + timedelta(hours=24)
    }, app.config['SECRET_KEY'])
    
    return jsonify({
        'token': token,
        'user': {
            'id': user[0],
            'username': user[1],
            'full_name': user[3],
            'email': user[4]
        }
    })

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'message': 'Username and password are required!'}), 400
    
    password_hash = hashlib.sha256(data['password'].encode()).hexdigest()
    
    conn = sqlite3.connect('hkid_appointment.db')
    c = conn.cursor()
    
    try:
        c.execute("INSERT INTO users (username, password_hash, full_name, email) VALUES (?, ?, ?, ?)",
                  (data['username'], password_hash, data.get('full_name', ''), data.get('email', '')))
        conn.commit()
        user_id = c.lastrowid
        conn.close()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'message': 'Username already exists!'}), 409
    
    token = jwt.encode({
        'user_id': user_id,
        'exp': datetime.utcnow() + timedelta(hours=24)
    }, app.config['SECRET_KEY'])
    
    return jsonify({
        'token': token,
        'user': {
            'id': user_id,
            'username': data['username'],
            'full_name': data.get('full_name', ''),
            'email': data.get('email', '')
        }
    }), 201

@app.route('/api/appointments', methods=['GET'])
@token_required
def get_appointments(current_user):
    conn = sqlite3.connect('hkid_appointment.db')
    c = conn.cursor()
    c.execute("SELECT * FROM appointments WHERE user_id=?", (current_user[0],))
    appointments = c.fetchall()
    conn.close()
    
    result = []
    for appt in appointments:
        result.append({
            'id': appt[0],
            'date': appt[2],
            'time': appt[3],
            'purpose': appt[4],
            'status': appt[5]
        })
    
    return jsonify(result)

@app.route('/api/appointments', methods=['POST'])
@token_required
def create_appointment(current_user):
    data = request.get_json()
    
    if not data or not data.get('date') or not data.get('time') or not data.get('purpose'):
        return jsonify({'message': 'Date, time and purpose are required!'}), 400
    
    # Check if the appointment date is in the future
    appointment_date = datetime.strptime(data['date'], '%Y-%m-%d')
    if appointment_date.date() < datetime.now().date():
        return jsonify({'message': 'Appointment date must be in the future!'}), 400
    
    conn = sqlite3.connect('hkid_appointment.db')
    c = conn.cursor()
    
    # Check if user already has an appointment on this date
    c.execute("SELECT * FROM appointments WHERE user_id=? AND appointment_date=?", 
              (current_user[0], data['date']))
    existing = c.fetchone()
    if existing:
        conn.close()
        return jsonify({'message': 'You already have an appointment on this date!'}), 409
    
    c.execute("INSERT INTO appointments (user_id, appointment_date, appointment_time, purpose) VALUES (?, ?, ?, ?)",
              (current_user[0], data['date'], data['time'], data['purpose']))
    conn.commit()
    appointment_id = c.lastrowid
    conn.close()
    
    return jsonify({
        'id': appointment_id,
        'date': data['date'],
        'time': data['time'],
        'purpose': data['purpose'],
        'status': 'pending'
    }), 201

@app.route('/api/appointments/<int:appointment_id>', methods=['DELETE'])
@token_required
def delete_appointment(current_user, appointment_id):
    conn = sqlite3.connect('hkid_appointment.db')
    c = conn.cursor()
    
    c.execute("SELECT * FROM appointments WHERE id=? AND user_id=?", (appointment_id, current_user[0]))
    appointment = c.fetchone()
    
    if not appointment:
        conn.close()
        return jsonify({'message': 'Appointment not found!'}), 404
    
    c.execute("DELETE FROM appointments WHERE id=?", (appointment_id,))
    conn.commit()
    conn.close()
    
    return jsonify({'message': 'Appointment deleted successfully!'})

@app.route('/api/available-slots/<date>', methods=['GET'])
def get_available_slots(date):
    # Generate available time slots for the given date
    # In a real system, you would check against existing appointments
    slots = []
    for hour in range(9, 17):  # From 9 AM to 5 PM
        if hour == 12:  # Skip lunch hour
            continue
        for minute in ['00', '30']:  # Every 30 minutes
            slots.append(f"{hour:02d}:{minute}")
    
    return jsonify(slots)

if __name__ == '__main__':
    app.run(debug=True, port=5000)