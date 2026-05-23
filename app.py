from flask import Flask
from dotenv import load_dotenv
from models import db
from routes.auth_routes import auth_bp
import os

load_dotenv()

app = Flask(__name__)

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'change-me')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///auth.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

app.register_blueprint(auth_bp, url_prefix='/api/auth')

with app.app_context():
    db.create_all()
    print('Database tables ready')

@app.route('/')
def index():
    return {'message': 'Auth API is running'}

if __name__ == '__main__':
    print('Server running at http://localhost:5000')
    app.run(debug=True, port=5000)