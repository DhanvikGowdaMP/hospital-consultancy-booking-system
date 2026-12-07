from flask import Blueprint, render_template, request
from sqlalchemy.exc import SQLAlchemyError

from app.services.appointment_service import (
    discover_doctors_with_slots,
    get_active_departments,
    get_doctor_discovery_summary_counts,
)

# Define main blueprint
main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    """Public homepage with live, database-driven doctor discovery."""
    raw_dept = (request.args.get("department_id") or "").strip()
    selected_dept_id = int(raw_dept) if raw_dept.isdigit() else None
    search_query = (request.args.get("q") or "").strip()
    availability_filter = (request.args.get("availability") or "").strip().lower()
    if availability_filter not in {"available", "unavailable"}:
        availability_filter = ""
    sort_by = (request.args.get("sort") or "").strip().lower()
    if sort_by not in {"experience", "rating"}:
        sort_by = ""

    departments = []
    doctors_with_slots = []
    doctor_summary = {"total_registered": 0, "verified_available": 0}
    discovery_error = False

    try:
        departments = get_active_departments()
        doctor_summary = get_doctor_discovery_summary_counts()
        doctors_with_slots = discover_doctors_with_slots(
            department_id=selected_dept_id,
            search_query=search_query,
            availability_filter=availability_filter or None,
            sort_by=sort_by or None,
        )
    except SQLAlchemyError:
        discovery_error = True

    return render_template(
        "index.html",
        title="Generic Hospital",
        status="Operational",
        message="System initialized successfully. Ready for service modules.",
        departments=departments,
        doctors_with_slots=doctors_with_slots,
        doctor_summary=doctor_summary,
        discovery_error=discovery_error,
        selected_dept_id=selected_dept_id,
        search_query=search_query,
        availability_filter=availability_filter,
        sort_by=sort_by,
    )
