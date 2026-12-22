import os
from flask import Flask, render_template, request, redirect, url_for, session, flash
from supabase import create_client, Client
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "krypt_secret_key_123")

# Configuración de Supabase
url: str = os.getenv("SUPABASE_URL")
key: str = os.getenv("SUPABASE_KEY")
supabase: Client = create_client(url, key)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['POST'])
def login():
    email = request.form.get('email')
    password = request.form.get('password')

    try:
        # Autenticación en Supabase
        auth_response = supabase.auth.sign_in_with_password({"email": email, "password": password})
        user = auth_response.user

        # Verificar Rol en la tabla 'profiles'
        profile = supabase.table('profiles').select('role').eq('id', user.id).single().execute()
        
        if profile.data:
            role = profile.data['role']
            session['user_id'] = user.id
            session['user_email'] = user.email
            session['role'] = role
            
            return redirect(url_for('dashboard'))
        else:
            flash("Perfil de usuario no encontrado.")
            return redirect(url_for('index'))

    except Exception as e:
        flash(f"Error de acceso: {str(e)}")
        return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    return render_template('dashboard.html', role=session['role'], email=session['user_email'])

@app.route('/logout')
def logout():
    supabase.auth.sign_out()
    session.clear()
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
