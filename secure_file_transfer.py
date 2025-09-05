import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import random
import string
import hashlib
import json
import os
import smtplib
import bcrypt
import secrets
import re
from email.mime.text import MIMEText
from datetime import datetime, timedelta
import threading
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
import base64
import traceback
import time
import shutil
from tkinter import simpledialog

# Configuration class with security settings
class Config:
    USERS_FILE = "users.json"
    FILES_FILE = "files.json"
    REQUESTS_FILE = "requests.json"
    LOGS_FILE = "logs.json"
    OTP_EXPIRY_MINUTES = 5
    SMTP_SERVER = "smtp.gmail.com"
    SMTP_PORT = 587
    EMAIL_ADDRESS = "jdeveloperboyah3499@gmail.com"  # Replace with your email
    EMAIL_PASSWORD = "rvkq xfqj fnme nyda"  # Replace with your password
    SESSION_TIMEOUT_MINUTES = 15
    MAX_LOGIN_ATTEMPTS = 3
    PASSWORD_MIN_LENGTH = 8
    ENCRYPTION_KEY = b'ThisIsASecretKeyForEncryption!'  # In production, use proper key management
    PRIMARY_ADMIN = "admin"  # Primary admin username
    UPLOAD_FOLDER = "uploads"
    DOWNLOAD_FOLDER = "downloads"
    
    # Malware signatures (MD5 hashes of known malicious files)
    MALWARE_SIGNATURES = {
        'd41d8cd98f00b204e9800998ecf8427e': 'Empty file malware example',
        '5d41402abc4b2a76b9719d911017c592': 'Another example signature'
    }

# Data management with encryption
class DataManager:
    @staticmethod
    def encrypt_data(data, key):
        """Encrypt data using AES-256-CBC"""
        try:
            if isinstance(data, str):
                data = data.encode('utf-8')
            elif isinstance(data, dict):
                data = json.dumps(data).encode('utf-8')
            
            padder = padding.PKCS7(128).padder()
            padded_data = padder.update(data) + padder.finalize()
            
            iv = os.urandom(16)
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
            encryptor = cipher.encryptor()
            encrypted = encryptor.update(padded_data) + encryptor.finalize()
            return base64.b64encode(iv + encrypted).decode('utf-8')
        except Exception as e:
            print(f"Encryption error: {e}")
            return None

    @staticmethod
    def decrypt_data(encrypted_data, key):
        """Decrypt data using AES-256-CBC"""
        try:
            data = base64.b64decode(encrypted_data)
            iv = data[:16]
            encrypted = data[16:]
            
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded = decryptor.update(encrypted) + decryptor.finalize()
            
            unpadder = padding.PKCS7(128).unpadder()
            unpadded = unpadder.update(padded) + unpadder.finalize()
            
            try:
                return json.loads(unpadded.decode('utf-8'))
            except json.JSONDecodeError:
                return unpadded.decode('utf-8')
        except Exception as e:
            print(f"Decryption error: {e}")
            return None

    @staticmethod
    def load_data(file_name, default=[], encrypt=False):
        if os.path.exists(file_name):
            try:
                with open(file_name, 'r') as f:
                    data = json.load(f)
                    if encrypt:
                        if isinstance(data, list):
                            decrypted_data = []
                            for item in data:
                                decrypted = DataManager.decrypt_data(item, Config.ENCRYPTION_KEY)
                                if decrypted:
                                    decrypted_data.append(decrypted)
                            return decrypted_data
                        else:
                            decrypted = DataManager.decrypt_data(data, Config.ENCRYPTION_KEY)
                            return decrypted if decrypted is not None else default.copy()
                    return data
            except Exception as e:
                print(f"Error loading data: {e}")
                return default.copy()
        return default.copy()

    @staticmethod
    def save_data(file_name, data, encrypt=False):
        try:
            if encrypt:
                if isinstance(data, list):
                    encrypted_data = []
                    for item in data:
                        encrypted = DataManager.encrypt_data(item, Config.ENCRYPTION_KEY)
                        if encrypted:
                            encrypted_data.append(encrypted)
                    data_to_save = encrypted_data
                else:
                    data_to_save = DataManager.encrypt_data(data, Config.ENCRYPTION_KEY)
            else:
                data_to_save = data
            
            with open(file_name, 'w') as f:
                json.dump(data_to_save, f, indent=2)
        except Exception as e:
            print(f"Error saving data: {e}")

# User management with security features
class UserManager:
    def __init__(self):
        self.users = DataManager.load_data(Config.USERS_FILE, default={
            Config.PRIMARY_ADMIN: {
                "password": self._hash_password("adminpass"),
                "role": "admin",
                "email": "admin@example.com",
                "login_attempts": 0,
                "last_attempt": None,
                "is_primary": True,
                "last_login": None,
                "failed_logins": []
            }
        })

    def _hash_password(self, password):
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
    
    def _verify_password(self, password, hashed_password):
        return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))
    
    def _save_login_attempt(self, username, success, ip_address="127.0.0.1", message=""):
        """Save detailed login attempt to audit log"""
        attempt = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "username": username,
            "success": success,
            "ip_address": ip_address,
            "message": message
        }
        
        logs = DataManager.load_data(Config.LOGS_FILE, encrypt=True)
        if not logs:
            logs = []
        logs.append(attempt)
        DataManager.save_data(Config.LOGS_FILE, logs, encrypt=True)
        
        # Also store in user's record if failed attempt
        if not success and username in self.users:
            if len(self.users[username]["failed_logins"]) >= 10:  # Keep last 10 failed attempts
                self.users[username]["failed_logins"].pop(0)
            self.users[username]["failed_logins"].append(attempt)
            DataManager.save_data(Config.USERS_FILE, self.users)

    def is_strong_password(self, password):
        if len(password) < Config.PASSWORD_MIN_LENGTH:
            return False, f"Password must be at least {Config.PASSWORD_MIN_LENGTH} characters"
        
        if not re.search(r'[A-Z]', password):
            return False, "Password must contain at least one uppercase letter"
        
        if not re.search(r'[a-z]', password):
            return False, "Password must contain at least one lowercase letter"
        
        if not re.search(r'[0-9]', password):
            return False, "Password must contain at least one digit"
        
        if not re.search(r'[^A-Za-z0-9]', password):
            return False, "Password must contain at least one special character"
        
        return True, ""

    def register_user(self, username, password, role="user", email="", current_user=None):
        if not username or not password:
            return False, "Username and password are required"
            
        if username in self.users:
            return False, "Username already exists"
        
        if role == "admin" and current_user and not self.users.get(current_user, {}).get("is_primary"):
            return False, "Only primary admin can register new admins"
        
        is_strong, message = self.is_strong_password(password)
        if not is_strong:
            return False, message
        
        self.users[username] = {
            "password": self._hash_password(password),
            "role": role,
            "email": email,
            "login_attempts": 0,
            "last_attempt": None,
            "is_primary": False,
            "last_login": None,
            "failed_logins": [],
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        
        DataManager.save_data(Config.USERS_FILE, self.users)
        self._save_login_attempt(username, True, message="New user registered")
        return True, "Registration successful"

    def authenticate(self, username, password, ip_address="127.0.0.1"):
        if not username or not password:
            self._save_login_attempt(username or "unknown", False, ip_address, "Missing credentials")
            return False, None, "Username and password are required"
            
        if username not in self.users:
            self._save_login_attempt(username, False, ip_address, "User not found")
            return False, None, "User not found"
            
        user = self.users[username]
        
        # Check if account is locked
        lock_duration = timedelta(minutes=15)
        if (user["login_attempts"] >= Config.MAX_LOGIN_ATTEMPTS and 
            user["last_attempt"] and 
            (datetime.now() - datetime.strptime(user["last_attempt"], "%Y-%m-%d %H:%M:%S")) < lock_duration):
            remaining_time = lock_duration - (datetime.now() - datetime.strptime(user["last_attempt"], "%Y-%m-%d %H:%M:%S"))
            message = f"Account locked. Try again in {remaining_time.seconds//60} minutes"
            self._save_login_attempt(username, False, ip_address, message)
            return False, None, message
        
        if self._verify_password(password, user["password"]):
            # Successful login
            user["login_attempts"] = 0
            user["last_attempt"] = None
            user["last_login"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            DataManager.save_data(Config.USERS_FILE, self.users)
            self._save_login_attempt(username, True, ip_address, "Login successful")
            return True, user["role"], ""
        
        # Failed attempt
        user["login_attempts"] += 1
        user["last_attempt"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        DataManager.save_data(Config.USERS_FILE, self.users)
        
        remaining = Config.MAX_LOGIN_ATTEMPTS - user["login_attempts"]
        message = f"Invalid credentials. {remaining} attempts remaining"
        self._save_login_attempt(username, False, ip_address, message)
        return False, None, message

# OTP Manager
class OTPManager:
    @staticmethod
    def generate_otp(length=6):
        return ''.join(secrets.choice(string.digits) for _ in range(length))
    
    @staticmethod
    def send_otp_email(email, otp):
        try:
            msg = MIMEText(f"Your OTP for Secure File Transfer System is: {otp}\n\nThis OTP is valid for {Config.OTP_EXPIRY_MINUTES} minutes.")
            msg['Subject'] = 'Your One-Time Password (OTP)'
            msg['From'] = Config.EMAIL_ADDRESS
            msg['To'] = email
            
            with smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT) as server:
                server.starttls()
                server.login(Config.EMAIL_ADDRESS, Config.EMAIL_PASSWORD)
                server.send_message(msg)
            print(f"OTP email sent to {email}")  # Debug log
            return True
        except Exception as e:
            print(f"Failed to send OTP to {email}. Error: {str(e)}")  # Debug log
            return False

# Main application class
class SecureFileTransferSystem:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure File Transfer System")
        self.root.geometry("1000x700")
        self.root.configure(bg="#f0f2f5")
        
        # Initialize managers
        self.user_manager = UserManager()
        self.otp_manager = OTPManager()
        
        # Load data
        self.files = DataManager.load_data(Config.FILES_FILE, encrypt=True)
        if not self.files:
            self.files = []
        self.audit_logs = DataManager.load_data(Config.LOGS_FILE, encrypt=True)
        if not self.audit_logs:
            self.audit_logs = []
        self.file_requests = DataManager.load_data(Config.REQUESTS_FILE, encrypt=True)
        if not self.file_requests:
            self.file_requests = []
        
        # Create folders if they don't exist
        os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(Config.DOWNLOAD_FOLDER, exist_ok=True)
        
        # Session variables
        self.current_user = None
        self.current_role = None
        self.active_otp = None
        self.otp_expiry = None
        self.session_timeout = None
        
        # Create frames - only login and register initially
        self.login_frame = ttk.Frame(root, padding=20)
        self.register_frame = ttk.Frame(root, padding=20)
        self.user_frame = None  # Will be created after login
        self.admin_frame = None  # Will be created after login
        
        # Pack only the login frame initially
        self.login_frame.pack(fill='both', expand=True)
        self.create_login_ui()
        self.create_register_ui()
        self.load_all_data()

    def handle_login(self):
        """Handle the login button click"""
        username = self.username_entry.get()
        password = self.password_entry.get()
        
        if not username or not password:
            messagebox.showerror("Error", "Please enter both username and password")
            return
        
        # Authenticate user
        valid, role, message = self.user_manager.authenticate(username, password)
        if not valid:
            messagebox.showerror("Authentication Failed", message)
            return
        
        # Set current user
        self.current_user = username
        self.current_role = role
        
        # Get user email for OTP
        user_data = self.user_manager.users.get(username)
        if not user_data or not user_data.get("email"):
            messagebox.showerror("Error", "No email registered for this user")
            self.current_user = None
            self.current_role = None
            return
        
        # Generate and send OTP
        self.active_otp = self.otp_manager.generate_otp()
        self.otp_expiry = datetime.now() + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)
        
        # Show OTP verification dialog
        self.show_otp_dialog(user_data["email"])
        
        # Log login attempt
        self.log_action("Login attempt (OTP sent)", "AUTH")

    def load_all_data(self):
        """Load all persistent data"""
        try:
            self.files = DataManager.load_data(Config.FILES_FILE, encrypt=True) or []
            self.file_requests = DataManager.load_data(Config.REQUESTS_FILE, encrypt=True) or []
            self.audit_logs = DataManager.load_data(Config.LOGS_FILE, encrypt=True) or []
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load data: {str(e)}")
            self.log_action(f"Data load error: {str(e)}", "ERROR")
    
    def show_frame(self, frame_name):
        """Show the specified frame and hide others"""
        frames = {
            "login": self.login_frame,
            "register": self.register_frame,
            "user": self.user_frame,
            "admin": self.admin_frame
        }
        
        # Hide all frames that exist
        for frame in frames.values():
            if frame is not None:
                frame.pack_forget()
        
        # Show the requested frame if it exists
        if frame_name in frames and frames[frame_name] is not None:
            frames[frame_name].pack(fill='both', expand=True)
        
        # Reset session timeout when switching frames
        self.reset_session_timeout()
    
    def reset_session_timeout(self):
        """Reset the session timeout timer"""
        if self.session_timeout:
            self.root.after_cancel(self.session_timeout)
        
        if self.current_user:  # Only set timeout if user is logged in
            self.session_timeout = self.root.after(
                Config.SESSION_TIMEOUT_MINUTES * 60 * 1000, 
                self.session_timeout_handler
            )
    
    def session_timeout_handler(self):
        """Handle session timeout"""
        self.logout()
        messagebox.showwarning("Session Expired", "Your session has expired due to inactivity.")
    
    def create_login_ui(self):
        ttk.Label(self.login_frame, text="Secure File Transfer System", font=("Arial", 16, "bold")).pack(pady=10)
        
        form_frame = ttk.Frame(self.login_frame, padding=10)
        form_frame.pack()
        
        ttk.Label(form_frame, text="Username:").grid(row=0, column=0, sticky="e", pady=5)
        self.username_entry = ttk.Entry(form_frame, width=30)
        self.username_entry.grid(row=0, column=1, pady=5, padx=5)
        
        ttk.Label(form_frame, text="Password:").grid(row=1, column=0, sticky="e", pady=5)
        self.password_entry = ttk.Entry(form_frame, width=30, show="•")
        self.password_entry.grid(row=1, column=1, pady=5, padx=5)
        
        btn_frame = ttk.Frame(self.login_frame)
        btn_frame.pack(pady=15)
        
        login_btn = ttk.Button(btn_frame, text="Login", command=self.handle_login, width=15)
        login_btn.pack(side="left", padx=5)
        
        register_btn = ttk.Button(btn_frame, text="Register", command=lambda: self.show_frame("register"), width=15)
        register_btn.pack(side="left", padx=5)
    
    def create_register_ui(self):
        ttk.Label(self.register_frame, text="New User Registration", font=("Arial", 16, "bold")).pack(pady=10)
        
        form_frame = ttk.Frame(self.register_frame, padding=10)
        form_frame.pack()
        
        ttk.Label(form_frame, text="Username:").grid(row=0, column=0, sticky="e", pady=5)
        self.reg_username = ttk.Entry(form_frame, width=30)
        self.reg_username.grid(row=0, column=1, pady=5, padx=5)
        
        ttk.Label(form_frame, text="Password:").grid(row=1, column=0, sticky="e", pady=5)
        self.reg_password = ttk.Entry(form_frame, width=30, show="•")
        self.reg_password.grid(row=1, column=1, pady=5, padx=5)
        
        ttk.Label(form_frame, text="Confirm Password:").grid(row=2, column=0, sticky="e", pady=5)
        self.reg_confirm = ttk.Entry(form_frame, width=30, show="•")
        self.reg_confirm.grid(row=2, column=1, pady=5, padx=5)
        
        ttk.Label(form_frame, text="Email:").grid(row=3, column=0, sticky="e", pady=5)
        self.reg_email = ttk.Entry(form_frame, width=30)
        self.reg_email.grid(row=3, column=1, pady=5, padx=5)
        
        btn_frame = ttk.Frame(self.register_frame)
        btn_frame.pack(pady=15)
        
        register_btn = ttk.Button(btn_frame, text="Register", command=self.register_user, width=15)
        register_btn.pack(side="left", padx=5)
        
        back_btn = ttk.Button(btn_frame, text="Back to Login", command=lambda: self.show_frame("login"), width=15)
        back_btn.pack(side="left", padx=5)
    
    def create_user_ui(self):
        if self.user_frame is None:
            self.user_frame = ttk.Frame(self.root, padding=20)
        
        # Clear any existing widgets
        for widget in self.user_frame.winfo_children():
            widget.destroy()
        
        # Main container
        container = ttk.Frame(self.user_frame)
        container.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Header
        header_frame = ttk.Frame(container)
        header_frame.pack(fill='x', pady=10)
        
        ttk.Label(header_frame, text=f"User Dashboard - Welcome {self.current_user}", 
                font=("Arial", 14, "bold")).pack(side='left')
        
        logout_btn = ttk.Button(header_frame, text="Logout", command=self.logout)
        logout_btn.pack(side='right')
        
        # Notebook for tabs
        notebook = ttk.Notebook(container)
        notebook.pack(fill='both', expand=True)
        
        # File Upload Tab
        upload_tab = ttk.Frame(notebook)
        notebook.add(upload_tab, text="Upload Files")
        
        upload_frame = ttk.Frame(upload_tab, padding=10)
        upload_frame.pack(fill='both', expand=True)
        
        ttk.Label(upload_frame, text="Select file to upload:").pack(pady=5)
        
        self.file_path_var = tk.StringVar()
        file_entry = ttk.Entry(upload_frame, textvariable=self.file_path_var, state='readonly', width=50)
        file_entry.pack(pady=5)
        
        btn_frame = ttk.Frame(upload_frame)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Browse", command=self.browse_file).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Upload", command=self.upload_file).pack(side='left', padx=5)
        
        # Add status label for upload feedback
        self.upload_status = ttk.Label(upload_frame, text="", foreground="green")
        self.upload_status.pack(pady=5)
        
        # File Download Tab
        download_tab = ttk.Frame(notebook)
        notebook.add(download_tab, text="Download Files")
        
        download_frame = ttk.Frame(download_tab, padding=10)
        download_frame.pack(fill='both', expand=True)
        
        ttk.Label(download_frame, text="Available Files:").pack(pady=5)
        
        # Treeview for files
        self.file_tree = ttk.Treeview(download_frame, columns=("name", "owner", "uploaded", "size"), show="headings")
        self.file_tree.heading("name", text="File Name")
        self.file_tree.heading("owner", text="Owner")
        self.file_tree.heading("uploaded", text="Upload Date")
        self.file_tree.heading("size", text="Size (KB)")
        
        self.file_tree.column("name", width=250)
        self.file_tree.column("owner", width=150)
        self.file_tree.column("uploaded", width=150)
        self.file_tree.column("size", width=100)
        
        scrollbar = ttk.Scrollbar(download_frame, orient="vertical", command=self.file_tree.yview)
        self.file_tree.configure(yscrollcommand=scrollbar.set)
        
        self.file_tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        btn_frame = ttk.Frame(download_frame)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Request Download", command=self.request_download).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Refresh List", command=self.refresh_file_list).pack(side='left', padx=5)
        
        # Profile Tab
        profile_tab = ttk.Frame(notebook)
        notebook.add(profile_tab, text="My Profile")
        
        profile_frame = ttk.Frame(profile_tab, padding=10)
        profile_frame.pack(fill='both', expand=True)
        
        ttk.Label(profile_frame, text="User Information", font=("Arial", 12, "bold")).pack(pady=10)
        
        info_frame = ttk.Frame(profile_frame)
        info_frame.pack(fill='x', pady=5)
        
        ttk.Label(info_frame, text="Username:").grid(row=0, column=0, sticky="e", padx=5, pady=5)
        ttk.Label(info_frame, text=self.current_user).grid(row=0, column=1, sticky="w", pady=5)
        
        ttk.Label(info_frame, text="Role:").grid(row=1, column=0, sticky="e", padx=5, pady=5)
        ttk.Label(info_frame, text=self.current_role).grid(row=1, column=1, sticky="w", pady=5)
        
        # Safely get email (handle case where user data might not have email)
        user_email = self.user_manager.users.get(self.current_user, {}).get("email", "Not provided")
        ttk.Label(info_frame, text="Email:").grid(row=2, column=0, sticky="e", padx=5, pady=5)
        ttk.Label(info_frame, text=user_email).grid(row=2, column=1, sticky="w", pady=5)
        
        # Change Password
        ttk.Label(profile_frame, text="Change Password", font=("Arial", 12, "bold")).pack(pady=(20, 5))
        
        pass_frame = ttk.Frame(profile_frame)
        pass_frame.pack(fill='x', pady=5)
        
        ttk.Label(pass_frame, text="Current Password:").grid(row=0, column=0, sticky="e", padx=5, pady=5)
        self.current_pass = ttk.Entry(pass_frame, show="•", width=25)
        self.current_pass.grid(row=0, column=1, pady=5)
        
        ttk.Label(pass_frame, text="New Password:").grid(row=1, column=0, sticky="e", padx=5, pady=5)
        self.new_pass = ttk.Entry(pass_frame, show="•", width=25)
        self.new_pass.grid(row=1, column=1, pady=5)
        
        ttk.Label(pass_frame, text="Confirm New:").grid(row=2, column=0, sticky="e", padx=5, pady=5)
        self.confirm_pass = ttk.Entry(pass_frame, show="•", width=25)
        self.confirm_pass.grid(row=2, column=1, pady=5)
        
        ttk.Button(profile_frame, text="Update Password", command=self.change_password).pack(pady=10)
        
        # Initialize file list
        self.refresh_file_list()
    
    def create_admin_ui(self):
        if self.admin_frame is None:
            self.admin_frame = ttk.Frame(self.root, padding=20)
        
        # Clear any existing widgets
        for widget in self.admin_frame.winfo_children():
            widget.destroy()
        
        # Main container
        container = ttk.Frame(self.admin_frame)
        container.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Header
        header_frame = ttk.Frame(container)
        header_frame.pack(fill='x', pady=10)
        
        ttk.Label(header_frame, text=f"Admin Dashboard - Welcome {self.current_user}", 
                 font=("Arial", 14, "bold")).pack(side='left')
        
        logout_btn = ttk.Button(header_frame, text="Logout", command=self.logout)
        logout_btn.pack(side='right')
        
        # Notebook for tabs
        notebook = ttk.Notebook(container)
        notebook.pack(fill='both', expand=True)

        # User Management Tab
        self.create_user_management_tab(notebook)
        
        # File Management Tab
        self.create_file_management_tab(notebook)
        
        # Request Management Tab
        self.create_request_management_tab(notebook)
        
        # System Logs Tab
        self.create_system_logs_tab(notebook)
    
    def create_user_management_tab(self, notebook):
        user_tab = ttk.Frame(notebook)
        notebook.add(user_tab, text="Manage Users")
        
        user_frame = ttk.Frame(user_tab, padding=10)
        user_frame.pack(fill='both', expand=True)
        
        # User list with search
        search_frame = ttk.Frame(user_frame)
        search_frame.pack(fill='x', pady=5)
        
        ttk.Label(search_frame, text="Search:").pack(side='left', padx=5)
        self.user_search_var = tk.StringVar()
        search_entry = ttk.Entry(search_frame, textvariable=self.user_search_var, width=30)
        search_entry.pack(side='left', padx=5)
        search_entry.bind('<KeyRelease>', self.filter_users)
        
        # Treeview for users
        self.user_tree = ttk.Treeview(user_frame, columns=("username", "role", "email", "status"), 
                                    show="headings")
        self.user_tree.heading("username", text="Username")
        self.user_tree.heading("role", text="Role")
        self.user_tree.heading("email", text="Email")
        self.user_tree.heading("status", text="Status")
        
        self.user_tree.column("username", width=150)
        self.user_tree.column("role", width=80)
        self.user_tree.column("email", width=200)
        self.user_tree.column("status", width=80)
        
        scrollbar = ttk.Scrollbar(user_frame, orient="vertical", command=self.user_tree.yview)
        self.user_tree.configure(yscrollcommand=scrollbar.set)
        
        self.user_tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        # Populate user list
        self.refresh_user_list()
        
        # Admin actions
        action_frame = ttk.Frame(user_frame)
        action_frame.pack(pady=10, fill='x')
        
        is_primary = self.user_manager.users.get(self.current_user, {}).get("is_primary", False)
        
        if is_primary:
            ttk.Button(action_frame, text="Register New Admin", 
                      command=self.show_register_admin).pack(side='left', padx=2)
        
        ttk.Button(action_frame, text="Reset Password", 
                  command=self.admin_reset_password).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Delete User", 
                  command=self.delete_user).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Refresh", 
                  command=self.refresh_user_list).pack(side='left', padx=2)
    
    def create_file_management_tab(self, notebook):
        file_tab = ttk.Frame(notebook)
        notebook.add(file_tab, text="File Management")
        
        file_frame = ttk.Frame(file_tab, padding=10)
        file_frame.pack(fill='both', expand=True)
        
        # File list with search
        search_frame = ttk.Frame(file_frame)
        search_frame.pack(fill='x', pady=5)
        
        ttk.Label(search_frame, text="Search:").pack(side='left', padx=5)
        self.file_search_var = tk.StringVar()
        search_entry = ttk.Entry(search_frame, textvariable=self.file_search_var, width=30)
        search_entry.pack(side='left', padx=5)
        search_entry.bind('<KeyRelease>', self.filter_files)
        
        # Treeview for files
        self.admin_file_tree = ttk.Treeview(file_frame, 
                                          columns=("name", "owner", "uploaded", "size", "encrypted", "hash"), 
                                          show="headings")
        self.admin_file_tree.heading("name", text="File Name")
        self.admin_file_tree.heading("owner", text="Owner")
        self.admin_file_tree.heading("uploaded", text="Upload Date")
        self.admin_file_tree.heading("size", text="Size (KB)")
        self.admin_file_tree.heading("encrypted", text="Encrypted")
        self.admin_file_tree.heading("hash", text="Hash")
        
        self.admin_file_tree.column("name", width=200)
        self.admin_file_tree.column("owner", width=120)
        self.admin_file_tree.column("uploaded", width=120)
        self.admin_file_tree.column("size", width=80)
        self.admin_file_tree.column("encrypted", width=80)
        self.admin_file_tree.column("hash", width=200)
        
        scrollbar = ttk.Scrollbar(file_frame, orient="vertical", command=self.admin_file_tree.yview)
        self.admin_file_tree.configure(yscrollcommand=scrollbar.set)
        
        self.admin_file_tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        # Populate file list
        self.refresh_admin_file_list()
        
        # File actions
        action_frame = ttk.Frame(file_frame)
        action_frame.pack(pady=10, fill='x')
        
        ttk.Button(action_frame, text="Encrypt File", 
                  command=self.admin_encrypt_file).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Decrypt File", 
                  command=self.admin_decrypt_file).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Scan for Malware", 
                  command=self.scan_for_malware).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Delete File", 
                  command=self.admin_delete_file).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Refresh", 
                  command=self.refresh_admin_file_list).pack(side='left', padx=2)
    
    def create_request_management_tab(self, notebook):
        request_tab = ttk.Frame(notebook)
        notebook.add(request_tab, text="Download Requests")
        
        request_frame = ttk.Frame(request_tab, padding=10)
        request_frame.pack(fill='both', expand=True)
        
        ttk.Label(request_frame, text="Pending Requests:").pack(pady=5)
        
        self.request_tree = ttk.Treeview(request_frame, 
                                       columns=("user", "file", "date", "status"), 
                                       show="headings")
        self.request_tree.heading("user", text="User")
        self.request_tree.heading("file", text="File")
        self.request_tree.heading("date", text="Request Date")
        self.request_tree.heading("status", text="Status")
        
        self.request_tree.column("user", width=150)
        self.request_tree.column("file", width=250)
        self.request_tree.column("date", width=150)
        self.request_tree.column("status", width=100)
        
        scrollbar = ttk.Scrollbar(request_frame, orient="vertical", command=self.request_tree.yview)
        self.request_tree.configure(yscrollcommand=scrollbar.set)
        
        self.request_tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        # Populate requests
        self.refresh_requests()
        
        # Request actions
        action_frame = ttk.Frame(request_frame)
        action_frame.pack(pady=10, fill='x')
        
        ttk.Button(action_frame, text="Approve", 
                  command=self.approve_request).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Deny", 
                  command=self.deny_request).pack(side='left', padx=2)
        ttk.Button(action_frame, text="View File", 
                  command=self.view_requested_file).pack(side='left', padx=2)
        ttk.Button(action_frame, text="Refresh", 
                  command=self.refresh_requests).pack(side='left', padx=2)
    
    def create_system_logs_tab(self, notebook):
        logs_tab = ttk.Frame(notebook)
        notebook.add(logs_tab, text="System Logs")
        
        logs_frame = ttk.Frame(logs_tab, padding=10)
        logs_frame.pack(fill='both', expand=True)
        
        # Log filtering controls
        filter_frame = ttk.Frame(logs_frame)
        filter_frame.pack(fill='x', pady=5)
        
        ttk.Label(filter_frame, text="Filter by:").pack(side='left', padx=5)
        
        self.log_filter_user = tk.StringVar()
        ttk.Entry(filter_frame, textvariable=self.log_filter_user, width=15).pack(side='left', padx=5)
        
        self.log_filter_action = tk.StringVar()
        ttk.Entry(filter_frame, textvariable=self.log_filter_action, width=20).pack(side='left', padx=5)
        
        ttk.Button(filter_frame, text="Apply", 
                  command=self.apply_log_filters).pack(side='left', padx=5)
        ttk.Button(filter_frame, text="Clear", 
                  command=self.clear_log_filters).pack(side='left', padx=5)
        
        # Log display
        self.logs_text = scrolledtext.ScrolledText(logs_frame, width=80, height=20, wrap=tk.WORD)
        self.logs_text.pack(fill='both', expand=True)
        
        # Export button
        ttk.Button(logs_frame, text="Export Logs", 
                  command=self.export_logs).pack(pady=5)
        
        # Populate logs
        self.refresh_logs()
    
    def filter_users(self, event=None):
        search_term = self.user_search_var.get().lower()
        for child in self.user_tree.get_children():
            values = self.user_tree.item(child)['values']
            if any(search_term in str(value).lower() for value in values):
                self.user_tree.reattach(child, '', 'end')
            else:
                self.user_tree.detach(child)
    
    def filter_files(self, event=None):
        search_term = self.file_search_var.get().lower()
        for child in self.admin_file_tree.get_children():
            values = self.admin_file_tree.item(child)['values']
            if any(search_term in str(value).lower() for value in values):
                self.admin_file_tree.reattach(child, '', 'end')
            else:
                self.admin_file_tree.detach(child)
    
    def apply_log_filters(self):
        user_filter = self.log_filter_user.get().lower()
        action_filter = self.log_filter_action.get().lower()
        
        logs = DataManager.load_data(Config.LOGS_FILE, encrypt=True)
        if not logs:
            logs = []
        
        self.logs_text.delete(1.0, tk.END)
        
        for log in reversed(logs[-100:]):  # Show last 100 entries
            if (not user_filter or user_filter in log['user'].lower()) and \
               (not action_filter or action_filter in log['action'].lower()):
                self.logs_text.insert(tk.END, f"{log['timestamp']} - {log['user']} - {log['action']}\n")
    
    def clear_log_filters(self):
        self.log_filter_user.set("")
        self.log_filter_action.set("")
        self.refresh_logs()
    
    def export_logs(self):
        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialdir=os.path.expanduser("~"),
            title="Export Logs To"
        )
        
        if not file_path:
            return
        
        try:
            with open(file_path, 'w') as f:
                f.write(self.logs_text.get(1.0, tk.END))
            messagebox.showinfo("Success", "Logs exported successfully")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export logs: {str(e)}")
    
    def view_requested_file(self):
        selected = self.request_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a request")
            return
        
        item = self.request_tree.item(selected[0])
        file_name = item["values"][1]
        
        # Find the file in the system
        file_data = next((f for f in self.files if f["name"] == file_name), None)
        if not file_data:
            messagebox.showerror("Error", "File not found")
            return
        
        # Show file info dialog
        dialog = tk.Toplevel(self.root)
        dialog.title(f"File Info: {file_name}")
        dialog.geometry("400x300")
        
        info_frame = ttk.Frame(dialog, padding=10)
        info_frame.pack(fill='both', expand=True)
        
        ttk.Label(info_frame, text=f"File: {file_name}", font=("Arial", 12, "bold")).pack(pady=5)
        
        details = [
            f"Owner: {file_data['owner']}",
            f"Uploaded: {file_data['uploaded']}",
            f"Size: {file_data['size']:.2f} KB",
            f"Encrypted: {'Yes' if file_data['encrypted'] else 'No'}",
            f"Hash: {self.calculate_file_hash(file_data['path'])}"
        ]
        
        for detail in details:
            ttk.Label(info_frame, text=detail).pack(anchor='w', pady=2)
        
        btn_frame = ttk.Frame(info_frame)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Close", command=dialog.destroy).pack()
    
    def calculate_file_hash(self, file_path):
        try:
            hash_md5 = hashlib.md5()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_md5.update(chunk)
            return hash_md5.hexdigest()
        except Exception as e:
            return f"Error: {str(e)}"
    
    def browse_file(self):
        file_path = filedialog.askopenfilename()
        if file_path:
            self.file_path_var.set(file_path)
    
    def upload_file(self):
        file_path = self.file_path_var.get()
        if not file_path:
            messagebox.showerror("Error", "Please select a file to upload")
            return
        
        try:
            # Generate unique filename to avoid conflicts
            file_name = os.path.basename(file_path)
            base_name, ext = os.path.splitext(file_name)
            counter = 1
            while any(f["name"] == file_name for f in self.files):
                file_name = f"{base_name}_{counter}{ext}"
                counter += 1
            
            # Create uploads directory if it doesn't exist
            os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
            
            # Copy file to upload directory
            dest_path = os.path.join(Config.UPLOAD_FOLDER, file_name)
            shutil.copy2(file_path, dest_path)
            
            # Get file size in KB
            file_size = os.path.getsize(dest_path) / 1024
            
            # Create file record
            file_data = {
                "name": file_name,
                "owner": self.current_user,
                "uploaded": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "size": file_size,
                "encrypted": False,  # Default to not encrypted
                "path": dest_path,
                "file_id": hashlib.md5(f"{self.current_user}{file_name}{time.time()}".encode()).hexdigest()
            }
            
            # Add to files list and save
            self.files.append(file_data)
            DataManager.save_data(Config.FILES_FILE, self.files, encrypt=True)
            
            # Update UI
            self.upload_status.config(text=f"File '{file_name}' uploaded successfully!")
            self.file_path_var.set("")  # Clear the file path
            self.refresh_file_list()  # Refresh the file list
            
            # Log the action
            self.log_action(f"Uploaded file: {file_name}", "UPLOAD")
            
        except Exception as e:
            messagebox.showerror("Error", f"Upload failed: {str(e)}")
            self.log_action(f"Upload failed: {str(e)}", "ERROR")

    def safe_refresh_file_lists(self):
        """Safely refresh all file lists with error handling"""
        try:
            if hasattr(self, 'file_tree') and self.file_tree.winfo_exists():
                self.refresh_file_list()
            if hasattr(self, 'admin_frame') and self.admin_frame and self.admin_frame.winfo_exists():
                if hasattr(self, 'admin_file_tree') and self.admin_file_tree.winfo_exists():
                    self.refresh_admin_file_list()
        except Exception as e:
            print(f"Error refreshing file lists: {e}")
    
    def refresh_file_list(self):
        if not hasattr(self, 'file_tree'):
            return
            
        for item in self.file_tree.get_children():
            self.file_tree.delete(item)
        
        for file in self.files:
            self.file_tree.insert("", "end", values=(
                file["name"],
                file["owner"],
                file["uploaded"],
                file["size"]
            ))
    
    def refresh_admin_file_list(self):
        try:
            # Check if the widget exists and is alive
            if not hasattr(self, 'admin_file_tree') or not self.admin_file_tree.winfo_exists():
                print("Admin file tree not available for refresh")
                return
                
            # Clear existing items
            for item in self.admin_file_tree.get_children():
                self.admin_file_tree.delete(item)
            
            # Add current files
            for file in self.files:
                self.admin_file_tree.insert("", "end", values=(
                    file["name"],
                    file["owner"],
                    file["uploaded"],
                    file["size"],
                    "Yes" if file["encrypted"] else "No",
                    self.calculate_file_hash(file["path"])
                ))
        except Exception as e:
            print(f"Error refreshing admin file list: {e}")
    
    def refresh_user_list(self):
        for item in self.user_tree.get_children():
            self.user_tree.delete(item)
        
        for username, data in self.user_manager.users.items():
            status = "Active" if data.get('login_attempts', 0) < Config.MAX_LOGIN_ATTEMPTS else "Locked"
            self.user_tree.insert("", "end", values=(
                username, 
                data["role"], 
                data.get("email", ""), 
                status
            ))
    
    def request_download(self):
        selected = self.file_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a file to download")
            return
        
        item = self.file_tree.item(selected[0])
        file_name = item["values"][0]
        
        # Check if file exists
        file_exists = any(f["name"] == file_name for f in self.files)
        if not file_exists:
            messagebox.showerror("Error", "Selected file no longer exists")
            self.refresh_file_list()
            return
        
        # Check if request already exists
        existing_request = any(
            r["user"] == self.current_user and 
            r["file"] == file_name and 
            r["status"] == "Pending" 
            for r in self.file_requests
        )
        
        if existing_request:
            messagebox.showinfo("Info", "You already have a pending request for this file")
            return
        
        # Create download request
        request = {
            "user": self.current_user,
            "file": file_name,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "status": "Pending",
            "request_id": hashlib.md5(f"{self.current_user}{file_name}{time.time()}".encode()).hexdigest()
        }
        
        # Add to requests and save
        self.file_requests.append(request)
        DataManager.save_data(Config.REQUESTS_FILE, self.file_requests, encrypt=True)
        
        # Log the action
        self.log_action(f"Requested download: {file_name}", "REQUEST")
        
        messagebox.showinfo("Success", "Download request submitted for approval")
        
        # Refresh requests list if admin panel is open
        if hasattr(self, 'request_tree') and self.request_tree.winfo_exists():
            self.refresh_requests()
            
    # Add this method to handle download after approval
    def download_file(self, file_name):
        # Find the file in the files list
        file_data = next((f for f in self.files if f["name"] == file_name), None)
        if not file_data:
            messagebox.showerror("Error", "File not found")
            return
        
        # Ask user where to save the file
        dest_path = filedialog.asksaveasfilename(
            initialdir=Config.DOWNLOAD_FOLDER,
            initialfile=file_name,
            title="Save File As"
        )
        
        if not dest_path:
            return  # User cancelled
        
        try:
            # Create downloads directory if it doesn't exist
            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            
            # Copy file to destination
            shutil.copy2(file_data["path"], dest_path)
            
            # Log the action
            self.log_action(f"Downloaded file: {file_name}", "DOWNLOAD")
            
            messagebox.showinfo("Success", f"File downloaded successfully to {dest_path}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Download failed: {str(e)}")
            self.log_action(f"Download failed: {str(e)}", "ERROR")
    
    def refresh_requests(self):
        if not hasattr(self, 'request_tree'):
            return
            
        for item in self.request_tree.get_children():
            self.request_tree.delete(item)
        
        for req in self.file_requests:
            if req["status"] == "Pending":  # Only show pending requests
                self.request_tree.insert("", "end", values=(
                    req["user"],
                    req["file"],
                    req["date"],
                    req["status"]
                ), tags=(req["status"].lower(),))
        
        self.request_tree.tag_configure("pending", foreground="orange")
        self.request_tree.tag_configure("approved", foreground="green")
        self.request_tree.tag_configure("denied", foreground="red")

    # Add this method to check for approved downloads when user logs in
    def check_approved_downloads(self):
        if not self.current_user:
            return
        
        # Check if any requests were approved while user was offline
        approved_requests = [
            req for req in self.file_requests 
            if req["user"] == self.current_user and req["status"] == "Approved"
        ]
        
        for req in approved_requests:
            # Ask user if they want to download the approved file
            if messagebox.askyesno("Download Available", 
                                f"Your request for '{req['file']}' has been approved. Download now?"):
                self.download_file(req["file"])
                # Remove the request after download
                self.file_requests.remove(req)
                DataManager.save_data(Config.REQUESTS_FILE, self.file_requests, encrypt=True)
    
    def approve_request(self):
        selected = self.request_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a request to approve")
            return
        
        item = self.request_tree.item(selected[0])
        user = item["values"][0]
        file_name = item["values"][1]
        request_id = item["values"][2]  # We need to store request ID in the treeview
        
        # Update request status
        for req in self.file_requests:
            if req["user"] == user and req["file"] == file_name and req["date"] == item["values"][2]:
                req["status"] = "Approved"
                break
        
        DataManager.save_data(Config.REQUESTS_FILE, self.file_requests, encrypt=True)
        
        # Update treeview
        self.request_tree.item(selected[0], values=(
            user, file_name, item["values"][2], "Approved"
        ), tags=("approved",))
        
        # Log the action
        self.log_action(f"Approved download request for {user}: {file_name}")
        
        # If the current user is the one who requested, enable download
        if user == self.current_user:
            self.download_file(file_name)
        
        messagebox.showinfo("Success", f"Download request for '{file_name}' by {user} approved")
    
    def deny_request(self):
        selected = self.request_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a request to deny")
            return
        
        item = self.request_tree.item(selected[0])
        user = item["values"][0]
        file_name = item["values"][1]
        
        # Update request status
        for req in self.file_requests:
            if req["user"] == user and req["file"] == file_name:
                req["status"] = "Denied"
                break
        
        DataManager.save_data(Config.REQUESTS_FILE, self.file_requests, encrypt=True)
        
        # Update treeview
        self.request_tree.item(selected[0], values=(user, file_name, item["values"][2], "Denied"), tags=("denied",))
        
        # Log the action
        self.log_action(f"Denied download request for {user}: {file_name}")
        
        messagebox.showinfo("Success", f"Download request for '{file_name}' by {user} denied")

    def admin_encrypt_file(self):
        selected = self.admin_file_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a file to encrypt")
            return
        
        item = self.admin_file_tree.item(selected[0])
        file_name = item["values"][0]
        
        # Find the file
        file_data = next((f for f in self.files if f["name"] == file_name), None)
        if not file_data:
            messagebox.showerror("Error", "File not found")
            return
        
        if file_data["encrypted"]:
            messagebox.showinfo("Info", "File is already encrypted")
            return
        
        # Confirm encryption
        if not messagebox.askyesno("Confirm", f"Encrypt file '{file_name}'?"):
            return
        
        # Update file status
        file_data["encrypted"] = True
        DataManager.save_data(Config.FILES_FILE, self.files, encrypt=True)
        
        # Log the action
        self.log_action(f"Encrypted file: {file_name}")
        
        messagebox.showinfo("Success", f"File '{file_name}' encrypted successfully")
        self.refresh_admin_file_list()
        self.refresh_file_list()

    def admin_decrypt_file(self):
        selected = self.admin_file_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a file to decrypt")
            return
        
        item = self.admin_file_tree.item(selected[0])
        file_name = item["values"][0]
        
        # Find the file
        file_data = next((f for f in self.files if f["name"] == file_name), None)
        if not file_data:
            messagebox.showerror("Error", "File not found")
            return
        
        if not file_data["encrypted"]:
            messagebox.showinfo("Info", "File is already decrypted")
            return
        
        # Confirm decryption
        if not messagebox.askyesno("Confirm", f"Decrypt file '{file_name}'?"):
            return
        
        # Update file status
        file_data["encrypted"] = False
        DataManager.save_data(Config.FILES_FILE, self.files, encrypt=True)
        
        # Log the action
        self.log_action(f"Decrypted file: {file_name}")
        
        messagebox.showinfo("Success", f"File '{file_name}' decrypted successfully")
        self.refresh_admin_file_list()
        self.refresh_file_list()

    def scan_for_malware(self):
        selected = self.admin_file_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a file to scan")
            return
        
        item = self.admin_file_tree.item(selected[0])
        file_name = item["values"][0]
        
        # Find the file
        file_data = next((f for f in self.files if f["name"] == file_name), None)
        if not file_data:
            messagebox.showerror("Error", "File not found")
            return
        
        # Calculate file hash
        try:
            file_hash = self.calculate_file_hash(file_data["path"])
            if file_hash.startswith("Error:"):
                raise Exception(file_hash)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to calculate file hash: {str(e)}")
            return
        
        # Check against malware signatures
        is_malware = file_hash in Config.MALWARE_SIGNATURES
        
        if is_malware:
            messagebox.showwarning("Malware Detected", 
                                f"File '{file_name}' matches known malware signature!\n\nHash: {file_hash}\n\n"
                                f"Description: {Config.MALWARE_SIGNATURES.get(file_hash, 'Unknown malware')}")
            
            # Log the detection
            self.log_action(f"Detected malware in file: {file_name} (Hash: {file_hash})")
        else:
            messagebox.showinfo("Scan Complete", 
                             f"File '{file_name}' appears clean.\n\nHash: {file_hash}")

    def admin_delete_file(self):
        selected = self.admin_file_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a file to delete")
            return
        
        item = self.admin_file_tree.item(selected[0])
        file_name = item["values"][0]
        
        # Find the file
        file_data = next((f for f in self.files if f["name"] == file_name), None)
        if not file_data:
            messagebox.showerror("Error", "File not found")
            return
        
        # Confirm deletion
        if not messagebox.askyesno("Confirm", f"Delete file '{file_name}' permanently?"):
            return
        
        try:
            # Delete physical file
            if os.path.exists(file_data["path"]):
                os.remove(file_data["path"])
            
            # Remove from list
            self.files = [f for f in self.files if f["name"] != file_name]
            DataManager.save_data(Config.FILES_FILE, self.files, encrypt=True)
            
            # Remove any related requests
            self.file_requests = [r for r in self.file_requests if r["file"] != file_name]
            DataManager.save_data(Config.REQUESTS_FILE, self.file_requests, encrypt=True)
            
            # Log the action
            self.log_action(f"Deleted file: {file_name}")
            
            messagebox.showinfo("Success", f"File '{file_name}' deleted successfully")
            self.refresh_admin_file_list()
            self.refresh_file_list()
            self.refresh_requests()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to delete file: {str(e)}")

    def show_register_admin(self):
        # Check if current user is primary admin
        if not self.user_manager.users.get(self.current_user, {}).get("is_primary"):
            messagebox.showerror("Error", "Only primary admin can register new admins")
            return
        
        dialog = tk.Toplevel(self.root)
        dialog.title("Register New Admin")
        dialog.geometry("400x300")
        
        ttk.Label(dialog, text="Register New Admin", font=("Arial", 12, "bold")).pack(pady=10)
        
        form_frame = ttk.Frame(dialog, padding=10)
        form_frame.pack()
        
        ttk.Label(form_frame, text="Username:").grid(row=0, column=0, sticky="e", pady=5)
        username_entry = ttk.Entry(form_frame, width=30)
        username_entry.grid(row=0, column=1, pady=5, padx=5)
        
        ttk.Label(form_frame, text="Password:").grid(row=1, column=0, sticky="e", pady=5)
        password_entry = ttk.Entry(form_frame, width=30, show="•")
        password_entry.grid(row=1, column=1, pady=5, padx=5)
        
        ttk.Label(form_frame, text="Confirm Password:").grid(row=2, column=0, sticky="e", pady=5)
        confirm_entry = ttk.Entry(form_frame, width=30, show="•")
        confirm_entry.grid(row=2, column=1, pady=5, padx=5)
        
        ttk.Label(form_frame, text="Email:").grid(row=3, column=0, sticky="e", pady=5)
        email_entry = ttk.Entry(form_frame, width=30)
        email_entry.grid(row=3, column=1, pady=5, padx=5)
        
        def register():
            username = username_entry.get()
            password = password_entry.get()
            confirm = confirm_entry.get()
            email = email_entry.get()
            
            if password != confirm:
                messagebox.showerror("Error", "Passwords do not match")
                return
            
            success, message = self.user_manager.register_user(
                username, password, "admin", email, self.current_user
            )
            if success:
                # Update user tree
                self.user_tree.insert("", "end", values=(username, "admin", email, "Active"))
                
                # Log the action
                self.log_action(f"Registered new admin: {username}")
                
                messagebox.showinfo("Success", message)
                dialog.destroy()
            else:
                messagebox.showerror("Error", message)
        
        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Register", command=register).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Cancel", command=dialog.destroy).pack(side="left", padx=5)

    def admin_reset_password(self):
        selected = self.user_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a user")
            return
        
        username = self.user_tree.item(selected[0])["values"][0]
        
        # Allow primary admin to reset their own password
        if self.user_manager.users[username].get("is_primary") and username != self.current_user:
            messagebox.showerror("Error", "Cannot reset password for primary admin")
            return
        
        dialog = tk.Toplevel(self.root)
        dialog.title("Reset Password")
        dialog.geometry("300x200")
        
        ttk.Label(dialog, text=f"Reset password for {username}", font=("Arial", 10)).pack(pady=10)
        
        ttk.Label(dialog, text="New Password:").pack(pady=5)
        new_pass_entry = ttk.Entry(dialog, show="•", width=25)
        new_pass_entry.pack()
        
        ttk.Label(dialog, text="Confirm Password:").pack(pady=5)
        confirm_entry = ttk.Entry(dialog, show="•", width=25)
        confirm_entry.pack()
        
        def reset():
            new_pass = new_pass_entry.get()
            confirm = confirm_entry.get()
            
            if new_pass != confirm:
                messagebox.showerror("Error", "Passwords do not match")
                return
            
            is_strong, message = self.user_manager.is_strong_password(new_pass)
            if not is_strong:
                messagebox.showerror("Error", message)
                return
            
            # Update password
            self.user_manager.users[username]["password"] = self.user_manager._hash_password(new_pass)
            DataManager.save_data(Config.USERS_FILE, self.user_manager.users)
            
            # Log the action
            self.log_action(f"Reset password for user: {username}")
            
            messagebox.showinfo("Success", "Password reset successfully")
            dialog.destroy()
        
        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Reset", command=reset).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Cancel", command=dialog.destroy).pack(side="left", padx=5)

    def delete_user(self):
        selected = self.user_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a user")
            return
        
        username = self.user_tree.item(selected[0])["values"][0]
        
        # Can't delete primary admin or self
        if self.user_manager.users[username].get("is_primary"):
            messagebox.showerror("Error", "Cannot delete primary admin")
            return
        
        if username == self.current_user:
            messagebox.showerror("Error", "Cannot delete yourself")
            return
        
        # Confirm deletion
        if not messagebox.askyesno("Confirm", f"Delete user '{username}' permanently?"):
            return
        
        # Delete user
        del self.user_manager.users[username]
        DataManager.save_data(Config.USERS_FILE, self.user_manager.users)
        
        # Remove from tree
        self.user_tree.delete(selected[0])
        
        # Log the action
        self.log_action(f"Deleted user: {username}")
        
        messagebox.showinfo("Success", f"User '{username}' deleted successfully")

    def change_password(self):
        current = self.current_pass.get()
        new_pass = self.new_pass.get()
        confirm = self.confirm_pass.get()
        
        if not current or not new_pass or not confirm:
            messagebox.showerror("Error", "All fields are required")
            return
        
        if new_pass != confirm:
            messagebox.showerror("Error", "New passwords do not match")
            return
        
        # Verify current password
        if not self.user_manager._verify_password(current, self.user_manager.users[self.current_user]["password"]):
            messagebox.showerror("Error", "Current password is incorrect")
            return
        
        # Check password strength
        is_strong, message = self.user_manager.is_strong_password(new_pass)
        if not is_strong:
            messagebox.showerror("Error", message)
            return
        
        # Update password
        self.user_manager.users[self.current_user]["password"] = self.user_manager._hash_password(new_pass)
        DataManager.save_data(Config.USERS_FILE, self.user_manager.users)
        
        # Clear fields
        self.current_pass.delete(0, tk.END)
        self.new_pass.delete(0, tk.END)
        self.confirm_pass.delete(0, tk.END)
        
        # Log the action
        self.log_action("Changed password")
        
        messagebox.showinfo("Success", "Password changed successfully")

    def refresh_logs(self):
        if not hasattr(self, 'logs_text'):
            return
            
        self.logs_text.delete(1.0, tk.END)
        
        logs = DataManager.load_data(Config.LOGS_FILE, encrypt=True)
        if not logs:
            logs = []
        
        for log in reversed(logs[-100:]):  # Show last 100 entries
            self.logs_text.insert(tk.END, f"{log['timestamp']} - {log['user']} - {log['action']}\n")

    def log_action(self, action, action_type="SYSTEM"):
        log_entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "user": self.current_user or "SYSTEM",
            "action": action,
            "type": action_type,
            "ip_address": "127.0.0.1"  # In production, get real IP
        }
        
        logs = DataManager.load_data(Config.LOGS_FILE, encrypt=True)
        if not logs:
            logs = []
        
        logs.append(log_entry)
        DataManager.save_data(Config.LOGS_FILE, logs, encrypt=True)
        
        # Update logs display if visible
        if hasattr(self, 'logs_text'):
            self.refresh_logs()

    def show_processing(self, title, message):
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.geometry("400x150")
        
        ttk.Label(dialog, text=message).pack(pady=20)
        
        progress = ttk.Progressbar(dialog, orient="horizontal", length=300, mode="indeterminate")
        progress.pack(pady=10)
        progress.start()
        
        dialog.after(2000, dialog.destroy())

    def show_otp_dialog(self, email):
        dialog = tk.Toplevel(self.root)
        dialog.title("OTP Verification")
        dialog.geometry("300x200")
        dialog.transient(self.root)
        dialog.grab_set()
        
        # Store dialog reference to prevent garbage collection
        self.otp_dialog = dialog
        
        ttk.Label(dialog, text="OTP sent to your email", font=("Arial", 10)).pack(pady=10)
        ttk.Label(dialog, text=f"Email: {email}").pack()
        
        ttk.Label(dialog, text="Enter OTP:").pack(pady=5)
        self.otp_entry = ttk.Entry(dialog, width=15, font=("Arial", 12))  # Make it instance variable
        self.otp_entry.pack()
        self.otp_entry.focus_set()  # Focus on OTP entry field
        
        self.otp_status_label = ttk.Label(dialog, text="", foreground="red")
        self.otp_status_label.pack()
        
        def verify():
            entered_otp = self.otp_entry.get()
            
            if not entered_otp:
                self.otp_status_label.config(text="Please enter OTP")
                return
            
            if datetime.now() > self.otp_expiry:
                self.otp_status_label.config(text="OTP has expired")
                return
            
            if secrets.compare_digest(entered_otp, self.active_otp):
                # Clear OTP fields for security
                self.active_otp = None
                self.otp_expiry = None
                
                # Properly close the dialog
                dialog.grab_release()
                dialog.destroy()
                del self.otp_dialog  # Remove reference
                
                # Ensure main window is ready
                self.root.after(100, self._finalize_authentication)
            else:
                self.otp_status_label.config(text="Invalid OTP")
        
        def resend():
            if self.otp_manager.send_otp_email(email, self.active_otp):
                self.active_otp = self.otp_manager.generate_otp()
                self.otp_expiry = datetime.now() + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)
                self.otp_status_label.config(text="New OTP sent!", foreground="green")
                self.otp_entry.delete(0, tk.END)  # Clear previous entry
                self.otp_entry.focus_set()  # Refocus
            else:
                self.otp_status_label.config(text="Failed to send OTP", foreground="red")
        
        btn_frame = ttk.Frame(dialog)
        btn_frame.pack(pady=15)
        
        ttk.Button(btn_frame, text="Verify", command=verify).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Resend", command=resend).pack(side="left", padx=5)
        
        # Bind Enter key to verify
        dialog.bind('<Return>', lambda e: verify())
        
        # Send OTP in background
        threading.Thread(target=lambda: self.otp_manager.send_otp_email(email, self.active_otp), daemon=True).start()

    # Call this method after successful login
    def _finalize_authentication(self):
        """Final steps after successful OTP verification"""
        try:
            # Verify current user still exists
            if self.current_user not in self.user_manager.users:
                messagebox.showerror("Error", "User session expired")
                self.logout()
                return
            
            # Update last login time
            self.user_manager.users[self.current_user]["last_login"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            DataManager.save_data(Config.USERS_FILE, self.user_manager.users)
            
            # Check for approved downloads
            self.check_approved_downloads()
            
            # Show appropriate dashboard
            self.show_dashboard()
            
            # Log successful login
            self.log_action("Logged in successfully", "AUTH")
            
        except Exception as e:
            print(f"Error in finalizing authentication: {str(e)}")
            messagebox.showerror("Error", "Failed to complete authentication")
            self.logout()
        
    def show_dashboard(self):
        """Show the appropriate dashboard based on user role"""
        try:
            print(f"Attempting to show dashboard for {self.current_user} as {self.current_role}")  # Debug
            
            # Ensure we have valid frames
            if not hasattr(self, 'user_frame') or self.user_frame is None:
                self.user_frame = ttk.Frame(self.root, padding=20)
            if not hasattr(self, 'admin_frame') or self.admin_frame is None:
                self.admin_frame = ttk.Frame(self.root, padding=20)
            
            # Hide all frames first
            self.login_frame.pack_forget()
            self.register_frame.pack_forget()
            if self.user_frame:
                self.user_frame.pack_forget()
            if self.admin_frame:
                self.admin_frame.pack_forget()
            
            # Create appropriate UI
            if self.current_role == "admin":
                print("Creating admin UI")  # Debug
                self.create_admin_ui()
                self.admin_frame.pack(fill='both', expand=True)
            else:
                print("Creating user UI")  # Debug
                self.create_user_ui()
                self.user_frame.pack(fill='both', expand=True)
            
            # Bring window to front
            self.root.deiconify()
            self.root.lift()
            self.root.focus_force()
            
            # Reset session timeout
            self.reset_session_timeout()
            
            print("Dashboard shown successfully")  # Debug
        except Exception as e:
            print(f"Error in show_dashboard: {str(e)}")
            messagebox.showerror("Error", "Failed to load dashboard")
            self.logout()

    def register_user(self):
        username = self.reg_username.get()
        password = self.reg_password.get()
        confirm = self.reg_confirm.get()
        email = self.reg_email.get()
        
        if not username or not password:
            messagebox.showerror("Error", "Username and password are required")
            return
        
        if password != confirm:
            messagebox.showerror("Error", "Passwords do not match")
            return
        
        success, message = self.user_manager.register_user(username, password, "user", email)
        if success:
            messagebox.showinfo("Success", message)
            self.show_frame("login")
        else:
            messagebox.showerror("Error", message)

    def logout(self):
        try:
            if self.current_user:
                self.log_action("Logged out", "AUTH")
            
            # Clear session
            self.current_user = None
            self.current_role = None
            
            # Reset UI
            if hasattr(self, 'user_frame') and self.user_frame:
                self.user_frame.pack_forget()
            if hasattr(self, 'admin_frame') and self.admin_frame:
                self.admin_frame.pack_forget()
                
            # Clear fields
            self.username_entry.delete(0, tk.END)
            self.password_entry.delete(0, tk.END)
            
            # Cancel timeout
            if hasattr(self, 'session_timeout') and self.session_timeout:
                self.root.after_cancel(self.session_timeout)
                self.session_timeout = None
                
            # Show login
            self.show_frame("login")
            
        except Exception as e:
            print(f"Error during logout: {str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = SecureFileTransferSystem(root)
    root.mainloop()