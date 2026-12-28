"""Record successful analyst actions in the same transaction as their target."""
from datetime import datetime

from app import db


class AnalystAction(db.Model):
    __tablename__ = 'analyst_actions'
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    actor = db.relationship('User')
    action = db.Column(db.String(40), nullable=False)
    target = db.Column(db.String(100), nullable=False)
    recorded_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    def to_dict(self):
        return dict(id=self.id, actor=self.actor.username, action=self.action,
                    target=self.target, timestamp=self.recorded_at.isoformat())


def record_action(actor_id, action, target):
    db.session.add(AnalystAction(actor_id=int(actor_id), action=action, target=str(target)))
