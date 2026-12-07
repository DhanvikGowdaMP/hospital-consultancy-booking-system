"""Central location for Flask extensions."""

from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate

# Initialize SQLAlchemy and Migrate extension instances
db = SQLAlchemy()
migrate = Migrate()
