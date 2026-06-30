# 🔐 SecureKeys — Plateforme de gestion de clés cryptographiques

Application web sécurisée permettant aux utilisateurs de générer, stocker, importer/exporter et gérer des clés cryptographiques (AES, RSA, Ed25519, API) avec authentification renforcée et protection contre les attaques courantes.

## ✨ Fonctionnalités

- **Authentification sécurisée** : hachage des mots de passe (bcrypt), protection CSRF, protection contre le brute force avec blocage temporaire par IP/email
- **Gestion des clés** : génération, réactivation, suppression, export/import chiffré (AES-256-GCM) avec mot de passe
- **Notifications email** : confirmation d'inscription, alertes de suppression de clé, réinitialisation de mot de passe (via PHPMailer/SMTP)
- **Réinitialisation de mot de passe** par token à expiration
- **Suppression de compte** avec transaction SQL et nettoyage des données associées
- **Nettoyage automatique** des clés expirées (script cron-ready)

## 🛡️ Sécurité

- Requêtes préparées (PDO/MySQLi) contre les injections SQL
- Tokens CSRF sur tous les formulaires sensibles
- Chiffrement AES-256-GCM pour l'export/import de clés
- Variables sensibles (DB, SMTP) externalisées via `.env`
- Limitation des tentatives de connexion (anti brute-force)

## 🛠️ Stack technique

- **Backend** : PHP 8, MySQLi
- **Frontend** : HTML, CSS (glassmorphism), JavaScript vanilla
- **Email** : PHPMailer
- **Cryptographie** : OpenSSL (AES-256-GCM), password_hash (bcrypt)

## 📦 Installation

```bash
git clone https://github.com/Othmane-elardi/securekeys.git
cd securekeys
composer install
cp .env.example .env
```

Remplis le fichier `.env` avec tes propres identifiants (base de données, SMTP).

Importe le schéma SQL (voir `database/schema.sql`) dans MySQL, puis lance un serveur local :

```bash
php -S localhost:8000
```

## 📸 Aperçu

<img width="1280" height="672" alt="L&#39;interface utilisateur (mode claire)" src="https://github.com/user-attachments/assets/5ac79c7f-e31c-481e-9b28-b9bdec07bd94" />
<img width="1131" height="967" alt="Page d_authentification" src="https://github.com/user-attachments/assets/5eac6d1d-a4a8-4790-a587-c4b7a024e65b" />



## 📄 Licence

Projet académique réalisé dans le cadre de ma formation d'Ingénieur d'État en Réseaux et Télécommunications.
