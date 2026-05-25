from datetime import datetime, timedelta
from flask import request, jsonify
from functools import wraps

# Simple in-memory rate limiter
# Stores { ip: [timestamp1, timestamp2, ...] }
request_counts = {}

def rate_limit(max_requests, window_minutes):
    """
    Decorator that limits requests per IP.
    max_requests: how many requests allowed
    window_minutes: within how many minutes
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            ip = request.remote_addr
            now = datetime.utcnow()
            window_start = now - timedelta(minutes=window_minutes)

            # Get or create list of request timestamps for this IP + route
            key = f"{ip}:{f.__name__}"
            if key not in request_counts:
                request_counts[key] = []

            # Remove timestamps outside the window
            request_counts[key] = [
                t for t in request_counts[key] if t > window_start
            ]

            # Check if limit exceeded
            if len(request_counts[key]) >= max_requests:
                return jsonify({
                    'message': f'Too many attempts. Try again in {window_minutes} minute(s).'
                }), 429

            # Record this request
            request_counts[key].append(now)
            return f(*args, **kwargs)
        return decorated
    return decorator