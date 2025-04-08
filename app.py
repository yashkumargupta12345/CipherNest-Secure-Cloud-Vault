import os
import hashlib
import cloudinary
import cloudinary.uploader
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file,after_this_request
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import requests
from blockchain import store_key, get_key
from flask_migrate import Migrate
from model import predict_malware



app = Flask(__name__)
app.secret_key = 'super_secret_key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
migrate = Migrate(app, db) 

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

cloudinary.config(
    cloud_name="<Enter Your Cloud Name Here>",
    api_key="<Enter Your Api Key Here>",
    api_secret="<Enter You Api Secrets>"
)

# Fix: Use `String` for file_id to prevent SQLite overflow errors
import time

def generate_file_id(filename):
    unique_string = filename + str(time.time())
    return hashlib.sha256(unique_string.encode()).hexdigest()  # Use hex for consistency


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class File(db.Model):
    id = db.Column(db.String(64), primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    file_url = db.Column(db.String(500), nullable=False)
    tx_hash = db.Column(db.String(66), nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

    user = db.relationship('User', backref='files')  #Added this relationship


class SharedFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.String(64), db.ForeignKey('file.id'), nullable=False)
    shared_with = db.Column(db.String(100), nullable=False)  # Username of recipient
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

    file = db.relationship('File', backref='shared_entries')


@login_manager.user_loader
def load_user(user_id):
    from sqlalchemy.orm import Session

    with Session(db.engine) as session:
        return session.get(User, int(user_id))


def format_key(key):
    return hashlib.sha256(key.encode()).digest()

def encrypt(input_bytes, key):
    key = format_key(key)
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.iv + cipher.encrypt(pad(input_bytes, AES.block_size))
    return ciphertext

def decrypt(ciphertext, key):
    key = format_key(key)
    iv = ciphertext[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext[AES.block_size:]), AES.block_size)
    return plaintext

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        if User.query.filter_by(username=username).first():
            flash('Username already exists', 'danger')
            return redirect(url_for('register'))

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid credentials', 'danger')

    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('home'))

@app.route('/dashboard')
@login_required
def dashboard():
    files = File.query.filter_by(user_id=current_user.id).all()
    return render_template('dashboard.html', files=files)

@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    if request.method == 'POST':
        uploaded_file = request.files['file']
        encryption_key = request.form['encryption_key']
        
        if not encryption_key:
            flash('Encryption key is required!', 'danger')
            return redirect(url_for('upload'))

        # Save file temporarily for malware scanning
        temp_file_path = f"temp_scan_{uploaded_file.filename}"
        uploaded_file.save(temp_file_path)

        # Scan for malware
        prediction = predict_malware(temp_file_path)
        if prediction == "Malware":
            os.remove(temp_file_path)  
            flash("Malicious file detected! Upload blocked.", "danger")
            return redirect(url_for('upload'))

        # Detect file extension and rename if needed
        filename, file_extension = os.path.splitext(uploaded_file.filename)
        safe_extension = file_extension
        if file_extension.lower() in ['.exe', '.bin']:
            safe_extension = '.safe'  
        
        safe_filename = f"{filename}{safe_extension}"

        
        with open(temp_file_path, 'rb') as f:
            input_data = f.read()

        encrypted_data = encrypt(input_data, encryption_key)

        # Generate unique file ID
        file_id = hashlib.sha256((uploaded_file.filename + str(time.time())).encode()).hexdigest()
        tx_hash = store_key(file_id, encryption_key)

        
        temp_encrypted_file_path = f"temp_{safe_filename}"
        with open(temp_encrypted_file_path, 'wb') as temp_file:
            temp_file.write(encrypted_data)

        # Upload encrypted file to Cloudinary
        try:
            cloudinary_response = cloudinary.uploader.upload(
                temp_encrypted_file_path,
                resource_type="raw"
            )
            file_url = cloudinary_response['secure_url']
        finally:
            # Clean up temporary files after upload
            os.remove(temp_file_path)
            os.remove(temp_encrypted_file_path)

        # Save entry to database with the original filename
        file_entry = File(
            id=str(file_id),
            filename=uploaded_file.filename,  
            file_url=file_url,
            tx_hash=tx_hash,
            user_id=current_user.id
        )

        db.session.add(file_entry)
        db.session.commit()

        flash('File uploaded and encrypted successfully!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('upload.html')




@app.route('/download/<file_id>', methods=['GET', 'POST'])
@login_required
def download(file_id):
    file_entry = File.query.get_or_404(file_id)

    shared_access = SharedFile.query.filter_by(
        file_id=file_entry.id,
        shared_with=current_user.username
    ).first()

    if file_entry.user_id != current_user.id and not shared_access:
        flash('Unauthorized access', 'danger')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        provided_key = request.form.get('encryption_key')
        if not provided_key:
            flash('Decryption key is required!', 'danger')
            return redirect(url_for('download', file_id=file_id))

        encrypted_key_from_chain = get_key(str(file_entry.id))

        if provided_key != encrypted_key_from_chain:
            flash('Incorrect decryption key!', 'danger')
            return redirect(url_for('download', file_id=file_id))

        response = requests.get(file_entry.file_url, stream=True)
        encrypted_file_path = f"downloaded_safe_file"

        with open(encrypted_file_path, 'wb') as f:
            f.write(response.content)

        with open(encrypted_file_path, 'rb') as f:
            encrypted_data = f.read()

        decrypted_data = decrypt(encrypted_data, provided_key)

        # Restore original file extension
        filename, file_extension = os.path.splitext(file_entry.filename)
        if file_extension.lower() == ".safe":  
            if filename.endswith(".exe") or filename.endswith(".bin"):
                restored_filename = filename  # Keep original extension
            else:
                restored_filename = filename + ".exe"  # Default to exe
        else:
            restored_filename = file_entry.filename

        decrypted_file_path = f"decrypted_{restored_filename}"

        with open(decrypted_file_path, 'wb') as f:
            f.write(decrypted_data)

        os.remove(encrypted_file_path)  

        @after_this_request
        def cleanup(response):
            os.remove(decrypted_file_path)  
            return response

        return send_file(decrypted_file_path, as_attachment=True)

    return render_template('download.html', file=file_entry)



@app.route('/delete/<file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    file_entry = File.query.get_or_404(file_id)

    
    if file_entry.user_id != current_user.id:
        flash('Unauthorized access', 'danger')
        return redirect(url_for('dashboard'))

    
    shared_files = SharedFile.query.filter_by(file_id=file_id).all()
    for shared_file in shared_files:
        db.session.delete(shared_file)

    # Delete file from Cloudinary (ensure filename extraction is correct)
    try:
        public_id = file_entry.file_url.split('/')[-1].split('.')[0]  # Extract Cloudinary's public_id
        cloudinary.uploader.destroy(public_id, resource_type="raw")
    except Exception as e:
        flash(f'Error deleting file from Cloudinary: {e}', 'danger')
        return redirect(url_for('dashboard'))

    # Delete the file entry from the database
    db.session.delete(file_entry)
    db.session.commit()

    flash('File deleted successfully!', 'success')
    return redirect(url_for('dashboard'))
@app.route('/share/<file_id>', methods=['GET', 'POST'])
@login_required
def share_file(file_id):
    file_entry = File.query.get_or_404(file_id)

    if file_entry.user_id != current_user.id:
        flash('Unauthorized access to share this file.', 'danger')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        recipient_username = request.form.get('recipient_username')
        recipient = User.query.filter_by(username=recipient_username).first()

        if not recipient:
            flash('Recipient user not found.', 'danger')
            return redirect(url_for('dashboard'))

        # Save the shared entry in database
        shared_file = SharedFile(
            file_id=file_entry.id,
            shared_with=recipient.username,
            owner_id=current_user.id
        )

        db.session.add(shared_file)
        db.session.commit()

        flash(f'File successfully shared with {recipient.username}!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('share.html', file=file_entry)

@app.route('/shared')
@login_required
def shared_files():
    shared_files = SharedFile.query.join(File).join(User).filter(
        SharedFile.shared_with == current_user.username
    ).all()

    return render_template('shared.html', shared_files=shared_files)

if __name__ == '__main__':
    app.run(debug=True)
