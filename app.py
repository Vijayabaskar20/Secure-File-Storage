from flask import Flask, render_template, request, send_file, redirect, url_for, flash
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from argon2.low_level import hash_secret_raw, Type
import os
import threading
import time

app = Flask(__name__)
app.secret_key = 'your_secret_key'
UPLOAD_FOLDER = 'uploads'
ENCRYPTED_FOLDER = 'encrypted'
DECRYPTED_FOLDER = 'decrypted'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)
os.makedirs(DECRYPTED_FOLDER, exist_ok=True)

# Derive AES-256 key using Argon2
def derive_key(password, salt):
    return hash_secret_raw(
        password.encode(), salt,
        time_cost=2, memory_cost=102400, parallelism=8,
        hash_len=32, type=Type.I
    )

# Auto-delete file after delay (in seconds)
def auto_delete(filepath, delay=120):
    def delayed():
        time.sleep(delay)
        if os.path.exists(filepath):
            os.remove(filepath)
    threading.Thread(target=delayed).start()

# Encrypt file with streaming
def encrypt_file(input_path, password, output_path):
    salt = get_random_bytes(16)
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM)
    nonce = cipher.nonce

    with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
        fout.write(salt + nonce)  # header
        while chunk := fin.read(4096):
            fout.write(cipher.encrypt(chunk))
        fout.write(cipher.digest())  # authentication tag

    auto_delete(input_path)
    auto_delete(output_path)

# Decrypt file with streaming
def decrypt_file(enc_path, password, dec_path):
    try:
        with open(enc_path, 'rb') as fin:
            salt = fin.read(16)
            nonce = fin.read(16)
            file_data = fin.read()

        key = derive_key(password, salt)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext = file_data[:-16]
        tag = file_data[-16:]
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)

        with open(dec_path, 'wb') as fout:
            fout.write(plaintext)

        auto_delete(enc_path)
        auto_delete(dec_path)
        return True

    except Exception as e:
        print("Decryption error:", e)
        return False

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/encrypt', methods=['POST'])
def encrypt():
    file = request.files['file']
    password = request.form['password']
    if file and password:
        filename = file.filename
        file_path = os.path.join(UPLOAD_FOLDER, filename)
        enc_path = os.path.join(ENCRYPTED_FOLDER, filename + ".enc")
        file.save(file_path)
        encrypt_file(file_path, password, enc_path)
        return send_file(enc_path, as_attachment=True)
    flash('File and password required')
    return redirect(url_for('index'))

@app.route('/decrypt', methods=['POST'])
def decrypt():
    file = request.files['file']
    password = request.form['password']
    if file and password:
        filename = file.filename
        enc_path = os.path.join(UPLOAD_FOLDER, filename)
        dec_path = os.path.join(DECRYPTED_FOLDER, 'dec_' + filename.replace('.enc', ''))
        file.save(enc_path)
        if decrypt_file(enc_path, password, dec_path):
            return send_file(dec_path, as_attachment=True)
        else:
            flash('Incorrect password or corrupted file')
            return redirect(url_for('index'))
    flash('File and password required')
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
