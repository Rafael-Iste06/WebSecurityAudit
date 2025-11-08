from flask import Flask, render_template, request
import requests
import re

app = Flask(__name__)

# Critères de sécurité
security_criteria = {
    'Strict-Transport-Security': "Le header 'Strict-Transport-Security' est manquant.",
    'Content-Security-Policy': "Le header 'Content-Security-Policy' est manquant.",
    'X-Content-Type-Options': "Le header 'X-Content-Type-Options' est manquant.",
    'X-XSS-Protection': "Le header 'X-XSS-Protection' est manquant.",
    'X-Frame-Options': "Le header 'X-Frame-Options' est manquant.",
    'Referrer-Policy': "Le header 'Referrer-Policy' est manquant.",
    'Feature-Policy': "Le header 'Feature-Policy' est manquant.",
    'Permissions-Policy': "Le header 'Permissions-Policy' est manquant."
}

# Fonction pour nettoyer l'URL en enlevant http:// ou https://
def clean_url(url):
    # Enlève le http:// ou https://
    return re.sub(r'^[a-zA-Z]+://', '', url)

# Fonction de vérification de sécurité
def check_security(headers):
    global security_criteria

    missing_info = []
    
    for header, message in security_criteria.items():
        if header not in headers:
            missing_info.append(message)

    return missing_info

# Route principale pour afficher le formulaire
@app.route('/')
def index():
    return render_template('index.html')

# Route pour analyser l'URL
@app.route('/check', methods=['POST'])
def check_website():
    url = request.form['url']
    
    # Nettoyer l'URL pour enlever "http://" ou "https://"
    cleaned_url = clean_url(url)
    
    try:
        # Récupérer les headers du site
        response = requests.get(f'http://{cleaned_url}')
        headers = response.headers
    except requests.exceptions.RequestException as e:
        return render_template('index.html', error=f"Erreur lors de l'analyse : {e}")
    
    # Vérifier les headers de sécurité
    missing_info = check_security(headers)
    #result = "Sécurisé" if len(missing_info) <= 3 else "Suspect"
    result = f"Sécurisé à {(len(security_criteria)-len(missing_info))/len(security_criteria)*100}%"

    # Afficher les résultats à l'utilisateur
    return render_template('index.html', url=url, result=result, missing_info="<br>".join(missing_info), security_problems=missing_info)

# Route pour afficher les recommandations
@app.route('/recommendations', methods=['POST', 'GET'])
def recommendations():
    return render_template('recommendations.html')

if __name__ == "__main__":
    app.run(debug=True, port=3000)
