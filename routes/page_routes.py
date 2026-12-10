"""Jinja-rendered application pages; data is loaded through existing APIs."""

from flask import Blueprint, current_app, render_template

from auth import login_required

pages_bp = Blueprint("pages", __name__)


@pages_bp.get("/")
def landing():
    return render_template("index.html", page_key="landing")


@pages_bp.get("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", page_key="dashboard")


@pages_bp.get("/upload")
@login_required
def upload_page():
    return render_template(
        "upload.html",
        page_key="upload",
        max_file_size=current_app.config["MAX_FILE_SIZE"],
        chunk_size=current_app.config["CHUNK_SIZE"],
    )


@pages_bp.get("/documents")
@login_required
def documents_page():
    return render_template("documents.html", page_key="documents")


@pages_bp.get("/documents/<int:document_id>")
@login_required
def document_detail_page(document_id):
    return render_template("document_detail.html", page_key="documents", document_id=document_id)


@pages_bp.get("/security")
@login_required
def security_page():
    return render_template("security.html", page_key="security")


@pages_bp.get("/profile")
@login_required
def profile_page():
    return render_template("profile.html", page_key="profile")
