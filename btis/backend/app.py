"""
AI-Driven Behavioral Threat Intelligence System (BTIS)
Main Flask Application
Enterprise SOC Architecture for Insider Threat Detection
"""

import os
import logging
import secrets
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import JWTManager, decode_token, get_jwt, verify_jwt_in_request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from flask_mail import Mail
from apscheduler.schedulers.background import BackgroundScheduler
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)

demo = os.getenv('BTIS_DEMO') == '1'
production = os.getenv('BTIS_ENV') == 'production'
if production and demo:
    raise RuntimeError('Disable demo mode in production')
for key in ('SECRET_KEY', 'JWT_SECRET_KEY'):
    value = os.getenv(key)
    if production and (not value or len(value) < 32):
        raise RuntimeError(f'Set a private {key} of at least 32 characters')
    app.config[key] = value or secrets.token_urlsafe(48)

database_url = os.getenv('DATABASE_URL', 'sqlite:///btis.db')
for prefix in ('postgres://', 'postgresql://'):
    if database_url.startswith(prefix):
        database_url = 'postgresql+psycopg://' + database_url[len(prefix):]
if production and not database_url.startswith('postgresql+psycopg://'):
    raise RuntimeError('Production requires PostgreSQL via DATABASE_URL')

app.config.update(
    SQLALCHEMY_ENGINE_OPTIONS={'pool_pre_ping': True},
    DEMO_MODE=demo,
    SQLALCHEMY_DATABASE_URI='sqlite:///btis-demo.db' if demo else database_url,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    JWT_ACCESS_TOKEN_EXPIRES=timedelta(hours=8),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

# Mail configuration
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME', '').strip()
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD', '').replace(' ', '')

# Initialize extensions
db = SQLAlchemy(app)
jwt = JWTManager(app)
origins = os.getenv('BTIS_ORIGINS', 'http://localhost:5173,http://127.0.0.1:5173').split(',')
CORS(app, resources={r"/api/*": {"origins": origins}})
socketio = SocketIO(app, cors_allowed_origins=origins, async_mode='threading')
mail = Mail(app)

# Import models and modules
from models.user import User, UserSession
from models.behavior import BehaviorLog, BehaviorPattern
from models.alert import Alert, Incident
from models.risk import RiskScore, RiskFactor
from modules.ml_engine import MLEngine
from modules.behavior_profiler import BehaviorProfiler
from modules.risk_engine import RiskEngine
from modules.alert_manager import AlertManager
from modules.threat_intel import ThreatIntelligence

# Initialize core modules
ml_engine = MLEngine('models/saved/demo' if demo else os.getenv('BTIS_MODEL_DIR', 'models/saved/live'))
behavior_profiler = BehaviorProfiler()
risk_engine = RiskEngine()
alert_manager = AlertManager(mail, socketio)
threat_intel = ThreatIntelligence()

# Background scheduler for periodic tasks
scheduler = BackgroundScheduler()

def periodic_risk_assessment():
    """Run periodic risk assessment for all users"""
    with app.app_context():
        try:
            logger.info("Running periodic risk assessment...")
            users = User.query.filter_by(is_active=True).all()
            for user in users:
                risk_engine.calculate_user_risk(user.id)
            socketio.emit('alerts_changed')
            logger.info(f"Risk assessment completed for {len(users)} users")
        except Exception as e:
            logger.error(f"Error in periodic risk assessment: {str(e)}")

# Schedule periodic tasks
scheduler.add_job(
    func=periodic_risk_assessment,
    trigger="interval",
    minutes=5,
    id='risk_assessment',
    replace_existing=True
)

# Register blueprints
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.behavior import behavior_bp
from routes.alerts import alerts_bp
from routes.users import users_bp
from routes.ml import ml_bp

app.register_blueprint(auth_bp, url_prefix='/api/auth')
app.register_blueprint(dashboard_bp, url_prefix='/api/dashboard')
app.register_blueprint(behavior_bp, url_prefix='/api/behavior')
app.register_blueprint(alerts_bp, url_prefix='/api/alerts')
app.register_blueprint(users_bp, url_prefix='/api/users')
app.register_blueprint(ml_bp, url_prefix='/api/ml')

from routes.simulation import simulation_bp
app.register_blueprint(simulation_bp, url_prefix='/api/simulation')

def valid_session(claims):
    subject = claims.get('sub')
    if not isinstance(subject, str) or not subject.isdecimal() or not claims.get('session_token'):
        return False
    return db.session.query(UserSession.id).join(User, User.id == UserSession.user_id).filter(
        User.id == int(subject), User.is_active.is_(True), User.role == claims.get('role'),
        UserSession.is_active.is_(True), UserSession.session_token == claims['session_token']
    ).first() is not None


@jwt.token_in_blocklist_loader
def revoked(_header, claims):
    return not valid_session(claims)


# Existing routes verify JWTs. Restrict writes centrally so new mutations default to admin.
COMMON = {'auth.logout', 'auth.change_password', 'behavior.log_behavior',
          'ml.detect_anomaly', 'ml.detect_anomaly_batch', 'ml.explain_prediction'}
ANALYST = {'alerts.acknowledge_alert', 'alerts.resolve_alert', 'alerts.escalate_alert',
           'alerts.create_incident', 'alerts.update_incident', 'users.flag_user'}
SIMULATIONS = {'simulation.simulate_insider_threat', 'behavior.simulate_behavior'}


@app.before_request
def authorize_write():
    if (request.method in {'GET', 'HEAD', 'OPTIONS'} or not request.blueprint
            or request.endpoint == 'auth.login'):
        return
    if request.endpoint in SIMULATIONS and not app.config['DEMO_MODE']:
        return jsonify(error='Demo mode is disabled'), 404
    verify_jwt_in_request()
    role = get_jwt()['role']
    if role == 'admin' or request.endpoint in COMMON:
        return
    if role == 'analyst' and request.endpoint in ANALYST:
        return
    return jsonify(error='Insufficient permissions'), 403


@app.after_request
def refresh_analysts(response):
    if request.endpoint in {'users.flag_user', 'alerts.update_incident', 'alerts.create_incident'} and response.status_code < 300:
        socketio.emit('alerts_changed')
    return response


@socketio.on('connect')
def handle_connect(auth=None):
    try:
        claims = decode_token((auth or {}).get('token', ''))
        return claims.get('type') == 'access' and valid_session(claims)
    except Exception:
        return False


@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return jsonify(error='Internal server error'), 500


@app.get('/api/health')
def health_check():
    try:
        db.session.execute(db.text('SELECT 1'))
    except Exception:
        db.session.rollback()
        return jsonify(status='unavailable'), 503
    trained = ml_engine.get_model_stats().get('trained', False)
    return jsonify(status='healthy' if trained else 'untrained', trained=trained)


def initialize_system():
    from utils.helpers import create_admin_user
    with app.app_context():
        db.create_all()
        ml_engine.initialize_models()
        create_admin_user()
