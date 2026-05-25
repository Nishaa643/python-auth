from flask import Blueprint, request, jsonify
from models import db, User
from utils.email import send_email
from utils.limiter import rate_limit
from datetime import datetime, timedelta
from functools import wraps
import secrets
import jwt
import os

auth_bp = Blueprint('auth', __name__)

SECRET_KEY = os.getenv('SECRET_KEY', 'change-me')
BASE_URL = os.getenv('BASE_URL', 'http://localhost:5000')

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            return jsonify({'message': 'No token provided.'}), 401
        token = auth_header.split(' ')[1]
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
            request.user = payload
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token has expired.'}), 403
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Invalid token.'}), 403
        return f(*args, **kwargs)
    return decorated

@auth_bp.route('/register', methods=['POST'])
@rate_limit(max_requests=5, window_minutes=60)
def register():
    data = request.get_json()
    name = data.get('name')
    email = data.get('email', '').lower().strip()
    password = data.get('password')
    if User.query.filter_by(email=email).first():
        return jsonify({'message': 'Email already registered'}), 400
    token = secrets.token_urlsafe(32)
    expiry = datetime.utcnow() + timedelta(hours=24)
    user = User(name=name, email=email, verification_token=token, verification_token_expiry=expiry)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    verify_url = f"{BASE_URL}/api/auth/verify-email?token={token}&email={email}"
    send_email(to=email, subject='Verify your email address', html=f'<div style="font-family:Arial,sans-serif;max-width:500px;margin:auto;"><h2>Welcome, {name}!</h2><p>Click below to verify your email. Expires in 24 hours.</p><a href="{verify_url}" style="display:inline-block;padding:12px 24px;background:#4F46E5;color:white;text-decoration:none;border-radius:6px;">Verify My Email</a></div>')
    return jsonify({'message': 'Registered! Check your email to verify your account.'}), 201

@auth_bp.route('/verify-email', methods=['GET'])
def verify_email():
    token = request.args.get('token')
    email = request.args.get('email')
    user = User.query.filter_by(email=email, verification_token=token).first()
    if not user or user.verification_token_expiry < datetime.utcnow():
        return jsonify({'message': 'Invalid or expired verification link.'}), 400
    user.is_verified = True
    user.verification_token = None
    user.verification_token_expiry = None
    db.session.commit()
    return jsonify({'message': 'Email verified! You can now log in.'})

@auth_bp.route('/login', methods=['POST'])
@rate_limit(max_requests=5, window_minutes=1)
def login():
    data = request.get_json()
    email = data.get('email', '').lower().strip()
    password = data.get('password')
    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        return jsonify({'message': 'Invalid email or password'}), 400
    if not user.is_verified:
        return jsonify({'message': 'Please verify your email first.'}), 401
    access_token = jwt.encode({'id': user.id, 'email': user.email, 'exp': datetime.utcnow() + timedelta(minutes=15)}, SECRET_KEY, algorithm='HS256')
    refresh_token = secrets.token_urlsafe(64)
    user.refresh_token = refresh_token
    user.refresh_token_expiry = datetime.utcnow() + timedelta(days=7)
    db.session.commit()
    return jsonify({'access_token': access_token, 'refresh_token': refresh_token, 'expires_in': 900, 'user': user.to_dict()})

@auth_bp.route('/refresh', methods=['POST'])
def refresh():
    data = request.get_json()
    refresh_token = data.get('refresh_token')
    if not refresh_token:
        return jsonify({'message': 'Refresh token required.'}), 400
    user = User.query.filter_by(refresh_token=refresh_token).first()
    if not user or user.refresh_token_expiry < datetime.utcnow():
        return jsonify({'message': 'Invalid or expired refresh token.'}), 401
    new_access_token = jwt.encode({'id': user.id, 'email': user.email, 'exp': datetime.utcnow() + timedelta(minutes=15)}, SECRET_KEY, algorithm='HS256')
    return jsonify({'access_token': new_access_token, 'expires_in': 900})

@auth_bp.route('/logout', methods=['POST'])
@token_required
def logout():
    user = User.query.get(request.user['id'])
    if user:
        user.refresh_token = None
        user.refresh_token_expiry = None
        db.session.commit()
    return jsonify({'message': 'Logged out successfully.'})

@auth_bp.route('/forgot-password', methods=['POST'])
@rate_limit(max_requests=3, window_minutes=60)
def forgot_password():
    email = request.get_json().get('email', '').lower().strip()
    user = User.query.filter_by(email=email).first()
    if user:
        reset_token = secrets.token_urlsafe(32)
        user.reset_password_token = reset_token
        user.reset_password_expiry = datetime.utcnow() + timedelta(hours=1)
        db.session.commit()
        reset_url = f"{BASE_URL}/api/auth/reset-password?token={reset_token}&email={email}"
        send_email(to=email, subject='Reset your password', html=f'<div style="font-family:Arial,sans-serif;max-width:500px;margin:auto;"><h2>Password Reset</h2><p>Click below to reset your password. Expires in 1 hour.</p><a href="{reset_url}" style="display:inline-block;padding:12px 24px;background:#DC2626;color:white;text-decoration:none;border-radius:6px;">Reset Password</a></div>')
    return jsonify({'message': 'If that email is registered, a reset link has been sent.'})

@auth_bp.route('/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    token = data.get('token')
    email = data.get('email', '').lower().strip()
    new_password = data.get('new_password')
    user = User.query.filter_by(email=email, reset_password_token=token).first()
    if not user or user.reset_password_expiry < datetime.utcnow():
        return jsonify({'message': 'Invalid or expired reset link.'}), 400
    user.set_password(new_password)
    user.reset_password_token = None
    user.reset_password_expiry = None
    db.session.commit()
    return jsonify({'message': 'Password reset successfully! You can now log in.'})

@auth_bp.route('/me', methods=['GET'])
@token_required
def get_me():
    user = User.query.get(request.user['id'])
    if not user:
        return jsonify({'message': 'User not found'}), 404
    return jsonify(user.to_dict())