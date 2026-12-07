# Generic Hospital – Online Hospital Consultancy & Appointment Booking System

## Overview
Generic Hospital is an online consultancy and appointment booking platform built with Python Flask, MySQL, and a modern Bootstrap 5 frontend.

---

## Project Structure
```text
Generic-Hospital/
├── .env.example            # Template for environment variables
├── .gitignore              # Files and folders excluded from Git
├── README.md               # Project setup and documentation
├── requirements.txt        # Python dependency declarations
├── run.py                  # Application entry point
├── app/
│   ├── __init__.py         # Application factory (create_app)
│   ├── config.py           # Environment configuration classes
│   ├── extensions.py       # Extension placeholder
│   ├── routes/
│   │   ├── __init__.py
│   │   └── main.py         # Welcome & health check route (GET /)
│   ├── services/
│   │   └── __init__.py
│   ├── static/
│   │   ├── css/
│   │   │   └── style.css
│   │   ├── js/
│   │   │   └── main.js
│   │   └── images/
│   │       └── .gitkeep
│   └── templates/
│       ├── base.html       # Base HTML template with Bootstrap 5
│       └── index.html      # Welcome page template
└── tests/
    ├── __init__.py
    └── test_basic.py       # Basic test using Python unittest
```

---

## Setup & Run Instructions (Windows PowerShell)

### 1. Open PowerShell and Navigate to the Project
```powershell
cd C:\myProjects\Generic-Hospital
```

### 2. Create and Activate Virtual Environment
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
> *Note: If PowerShell displays a script execution policy restriction, run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process` in your current terminal session and re-run the activation command.*

### 3. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Copy `.env.example` to `.env`:
```powershell
Copy-Item .env.example .env
```
Open `.env` and configure your local settings if needed.

### 5. Run the Application
```powershell
python run.py
```
Open your browser and navigate to:
```text
http://127.0.0.1:5000/
```

### 6. Run the Basic Unit Tests
```powershell
python -m unittest discover tests
```
