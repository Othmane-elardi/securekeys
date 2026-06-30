<?php
require 'config.php';
require 'send_mailer.php';

// Générer un token CSRF
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if (isset($_POST["submit"])) {
    // Vérification CSRF
    if (empty($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $_SESSION['error'] = "Token de sécurité invalide";
        header("Location: register.php");
        exit();
    }

    // Nettoyage des entrées
    $fullname = filter_input(INPUT_POST, 'fullname', FILTER_SANITIZE_STRING);
    $email = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL);
    $Phone_number = filter_input(INPUT_POST, 'Phone_number', FILTER_SANITIZE_STRING);
    $password = $_POST["password"];
    $Confirmedpassword = $_POST["Confirmedpassword"];

    // Validation
    if (empty($fullname) || strlen($fullname) > 100) {
        $_SESSION['error'] = "Le nom doit contenir entre 1 et 100 caractères";
        $_SESSION['form_data'] = $_POST;
        header("Location: register.php");
        exit();
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $_SESSION['error'] = "Adresse email invalide";
        $_SESSION['form_data'] = $_POST;
        header("Location: register.php");
        exit();
    }

    if (!preg_match("/^[0-9]{10,15}$/", $Phone_number)) {
        $_SESSION['error'] = "Numéro de téléphone invalide (10-15 chiffres)";
        $_SESSION['form_data'] = $_POST;
        header("Location: register.php");
        exit();
    }

    if (strlen($password) < 8) {
        $_SESSION['error'] = "Le mot de passe doit contenir au moins 8 caractères";
        $_SESSION['form_data'] = $_POST;
        header("Location: register.php");
        exit();
    }

    if ($password !== $Confirmedpassword) {
        $_SESSION['error'] = "Les mots de passe ne correspondent pas";
        $_SESSION['form_data'] = $_POST;
        header("Location: register.php");
        exit();
    }

    // Vérifier si l'email existe déjà
    $check = $conn->prepare("SELECT id FROM users WHERE email = ?");
    $check->bind_param("s", $email);
    $check->execute();
    if ($check->get_result()->num_rows > 0) {
        $_SESSION['error'] = "Cet email est déjà utilisé";
        $_SESSION['form_data'] = $_POST;
        header("Location: register.php");
        exit();
    }
    $check->close();

    // Hachage du mot de passe
    $hashed_password = password_hash($password, PASSWORD_DEFAULT);

    // Insertion
    $stmt = $conn->prepare("INSERT INTO users (fullname, email, Phone_number, password) VALUES (?, ?, ?, ?)");
    $stmt->bind_param("ssss", $fullname, $email, $Phone_number, $hashed_password);

    if ($stmt->execute()) {
        $subject = "Bienvenue sur SecureKeys";
        $body = "Bonjour " . htmlspecialchars($fullname) . ",<br><br>"
          . "Votre inscription sur SecureKeys a été réalisée avec succès.<br>"
          . "Vous pouvez maintenant générer et gérer vos clés de sécurité.<br><br>"
          . "Cordialement,<br>L'équipe SecureKeys";
    
        sendEmail($email, $subject, $body);

        $_SESSION['success'] = "Inscription réussie. Vous pouvez maintenant vous connecter.";
        header("Location: login.php");
        exit();
    } else {
        error_log("Erreur inscription: " . $stmt->error);
        $_SESSION['error'] = "Une erreur est survenue lors de l'inscription";
        $_SESSION['form_data'] = $_POST;
        header("Location: register.php");
        exit();
    }
    $stmt->close();
}
?>
<!DOCTYPE html>
<html lang="fr" data-theme="light">
<head>
    <title>SecureKey Manager - Inscription</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <link rel="stylesheet" href="style.css">
</head>
<body class="auth-page">
    <div class="gradient-background"></div>
    
    <main class="auth-container">
        <div class="brand-header">
            <h1 class="app-title">Secure<span>Keys</span></h1>
        </div>
        
        <form id="registerForm" class="auth-form card" action="" method="post" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
            
            <div class="form-group">
                <label for="fullname">Nom complet</label>
                <input type="text" name="fullname" id="fullname" required class="input-field" 
                       value="<?= isset($_SESSION['form_data']['fullname']) ? htmlspecialchars($_SESSION['form_data']['fullname']) : '' ?>" 
                       placeholder="Entrez votre nom">
                <i class="fas fa-user input-icon"></i>
            </div>
            
            <div class="form-group">
                <label for="email">Email</label>
                <input type="email" name="email" id="email" required class="input-field" 
                       value="<?= isset($_SESSION['form_data']['email']) ? htmlspecialchars($_SESSION['form_data']['email']) : '' ?>" 
                       placeholder="Entrez votre email">
                <i class="fas fa-envelope input-icon"></i>
            </div>
            
            <div class="form-group">
                <label for="Phone_number">Numéro de téléphone</label>
                <input type="tel" name="Phone_number" id="Phone_number" required class="input-field" 
                       value="<?= isset($_SESSION['form_data']['Phone_number']) ? htmlspecialchars($_SESSION['form_data']['Phone_number']) : '' ?>" 
                       placeholder="Entrez votre numéro">
                <i class="fas fa-phone input-icon"></i>
            </div>
            
            <div class="form-group">
                <label for="password">Mot de passe</label>
                <div class="password-container">
                    <input type="password" name="password" id="password" required class="input-field" placeholder="••••••••">
                    <i class="fas fa-lock input-icon"></i>
                    <button type="button" class="toggle-password"><i class="fas fa-eye"></i></button>
                </div>
            </div>
            
            <div class="form-group">
                <label for="Confirmedpassword">Confirmer le Mot de passe</label>
                <div class="password-container">
                    <input type="password" name="Confirmedpassword" id="Confirmedpassword" required class="input-field" placeholder="••••••••">
                    <i class="fas fa-lock input-icon"></i>
                    <button type="button" class="toggle-password"><i class="fas fa-eye"></i></button>
                </div>
            </div>
            
            <button type="submit" name="submit" class="primary-btn"><span>S'inscrire</span></button>
            
            <div id="toast-container"></div>
            
            <div class="auth-links">
                <a href="login.php" class="link">Déjà un compte?</a>
            </div>
        </form>
        
        <div class="security-badge">
            <i class="fas fa-shield-alt"></i>
            <span>Chiffrement AES-256 & TLS 1.3</span>
        </div>
    </main>

    <script>
        // Gestion des mots de passe
        document.querySelectorAll('.toggle-password').forEach(button => {
            button.addEventListener('click', function() {
                const input = this.parentElement.querySelector('input');
                const icon = this.querySelector('i');
                
                if (input.type === 'password') {
                    input.type = 'text';
                    icon.classList.replace('fa-eye', 'fa-eye-slash');
                } else {
                    input.type = 'password';
                    icon.classList.replace('fa-eye-slash', 'fa-eye');
                }
            });
        });

        // Fonction pour afficher les toasts
        function showToast(message, type) {
            const toastContainer = document.getElementById('toast-container');
            const toast = document.createElement('div');
            toast.className = `toast toast-${type}`;
            toast.innerHTML = `
                <i class="fas ${type === 'error' ? 'fa-exclamation-circle' : 'fa-check-circle'}"></i>
                <span>${message}</span>
            `;
            
            toastContainer.appendChild(toast);
            
            setTimeout(() => {
                toast.classList.add('toast-exit');
                setTimeout(() => toast.remove(), 300);
            }, 5000);
            
            // Fermer au clic
            toast.addEventListener('click', () => {
                toast.classList.add('toast-exit');
                setTimeout(() => toast.remove(), 300);
            });
        }

        // Afficher les messages PHP
        <?php if (isset($_SESSION['error'])): ?>
            showToast('<?= addslashes($_SESSION['error']) ?>', 'error');
            <?php unset($_SESSION['error']); ?>
        <?php endif; ?>
        
        <?php if (isset($_SESSION['success'])): ?>
            showToast('<?= addslashes($_SESSION['success']) ?>', 'success');
            <?php unset($_SESSION['success']); ?>
        <?php endif; ?>
        
        <?php if (isset($_SESSION['form_data'])): ?>
            <?php unset($_SESSION['form_data']); ?>
        <?php endif; ?>
    </script>
</body>
</html>