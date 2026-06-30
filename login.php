<?php
session_start();

require 'config.php';


// Générer un token CSRF
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if (isset($_POST["submit"])) {
    // Vérification CSRF
    if (empty($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Token de sécurité invalide"
        ];
        header("Location: login.php");
        exit();
    }
    

    $email = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL);
    $password = $_POST["password"];
    $ip = $_SERVER['REMOTE_ADDR'];

    // Vérifier les tentatives de connexion
    if (checkBruteForce($conn, $email, $ip)) {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Trop de tentatives. Réessayez dans 5 minutes."
        ];
        header("Location: login.php");
        exit();
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Adresse email invalide"
        ];
        $_SESSION['form_data'] = ['email' => $email];
        header("Location: login.php");
        exit();
    }

    $stmt = $conn->prepare("SELECT id, password, fullname FROM users WHERE email = ?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $stmt->store_result();
    $stmt->bind_result($id, $hashed_password, $fullname);
    $stmt->fetch();

    if ($stmt->num_rows > 0 && password_verify($password, $hashed_password)) {
        // Authentification réussie
        clearLoginAttempts($conn, $email, $ip);
        
        $_SESSION["login"] = true;
        $_SESSION["id"] = $id;
        $_SESSION["fullname"] = $fullname;
        $_SESSION["email"] = $email;
        
        // Enregistrement de l'historique de connexion
        $insert_stmt = $conn->prepare("
            INSERT INTO login_history 
            (user_id, login_time, ip_address) 
            VALUES (?, NOW(), ?)
        ");
        $insert_stmt->bind_param("is", $id, $ip);
        $insert_stmt->execute();
        $insert_stmt->close();
        
        $_SESSION['toast'] = [
            'type' => 'success',
            'message' => "Connexion réussie. Bienvenue, $fullname !"
        ];
        
        header("Location: dashboard.php");
        exit();
    } else {
        // Enregistrer la tentative échouée
        recordFailedAttempt($conn, $email, $ip);
        
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Email ou mot de passe incorrect"
        ];
        $_SESSION['form_data'] = ['email' => $email];
        header("Location: login.php");
        exit();
    }
}
?>
<!DOCTYPE html>
<html lang="fr" data-theme="light">
<head>
    <title>SecureKey Manager - Connexion</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <link rel="stylesheet" href="style.css">
    <style>
        .hidden { display: none; }
        .blocked-message {
            background-color: #f8d7da;
            color: #721c24;
            padding: 10px;
            border-radius: 5px;
            margin-bottom: 15px;
            text-align: center;
        }
    </style>
</head>
<body class="auth-page">
    <div class="gradient-background"></div>
    
    <main class="auth-container">
        <div class="brand-header">
            <h1 class="app-title">Secure<span>Keys</span></h1>
        </div>
        
        <div id="blocked-message" class="blocked-message hidden">
            Trop de tentatives. Veuillez réessayer dans <span id="countdown">5:00</span>.
        </div>
        
        <form id="loginForm" class="auth-form card" action="" method="post" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
            
            <div class="form-group">
                <label for="email">Email</label>
                <input type="email" name="email" id="email" required class="input-field" 
                       value="<?= isset($_SESSION['form_data']['email']) ? htmlspecialchars($_SESSION['form_data']['email']) : '' ?>" 
                       placeholder="Entrez votre email">
                <i class="fas fa-envelope input-icon"></i>
            </div>
            
            <div class="form-group">
                <label for="password">Mot de passe</label>
                <div class="password-container">
                    <input type="password" name="password" id="password" required class="input-field" placeholder="••••••••">
                    <i class="fas fa-lock input-icon"></i>
                    <button type="button" class="toggle-password"><i class="fas fa-eye"></i></button>
                </div>
            </div>
            
            <button type="submit" name="submit" class="primary-btn"><span>Se connecter</span></button>
            <div id="toast-container" class="toast-container"></div>
            <div class="auth-links">
                <a href="Forgot.php" class="link">Mot de passe oublié?</a>
                <a href="register.php" class="link">Pas de compte?</a>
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
                <span class="toast-close"><i class="fas fa-times"></i></span>
            `;
            
            toastContainer.appendChild(toast);
            
            const autoClose = setTimeout(() => {
                toast.classList.add('toast-exit');
                setTimeout(() => toast.remove(), 300);
            }, 5000);
            
            const closeBtn = toast.querySelector('.toast-close');
            closeBtn.addEventListener('click', () => {
                clearTimeout(autoClose);
                toast.classList.add('toast-exit');
                setTimeout(() => toast.remove(), 300);
            });
        }

        // Vérifier l'état de blocage
        function checkBlockStatus() {
            const email = document.getElementById('email').value;
            if (!email) return;
            
            fetch('check_block_status.php?email=' + encodeURIComponent(email))
                .then(response => response.json())
                .then(data => {
                    if (data.blocked) {
                        document.getElementById('blocked-message').classList.remove('hidden');
                        document.getElementById('loginForm').querySelector('button[type="submit"]').disabled = true;
                        startCountdown(data.seconds_left);
                    }
                });
        }

        // Compte à rebours
        function startCountdown(seconds) {
            const countdownEl = document.getElementById('countdown');
            let timer = seconds;
            
            const interval = setInterval(() => {
                const minutes = Math.floor(timer / 60);
                const secs = timer % 60;
                countdownEl.textContent = `${minutes}:${secs < 10 ? '0' : ''}${secs}`;
                
                if (--timer < 0) {
                    clearInterval(interval);
                    document.getElementById('blocked-message').classList.add('hidden');
                    document.getElementById('loginForm').querySelector('button[type="submit"]').disabled = false;
                }
            }, 1000);
        }

        // Vérifier au chargement de la page
        window.addEventListener('load', checkBlockStatus);
        
        // Vérifier quand l'email change
        document.getElementById('email').addEventListener('change', checkBlockStatus);

        // Afficher le toast s'il existe en session
        <?php if (isset($_SESSION['toast'])): ?>
            showToast('<?= addslashes($_SESSION['toast']['message']) ?>', '<?= $_SESSION['toast']['type'] ?>');
            <?php unset($_SESSION['toast']); ?>
        <?php endif; ?>
    </script>
</body>
</html>
<?php
// Nettoyage des données de formulaire stockées
if (isset($_SESSION['form_data'])) {
    unset($_SESSION['form_data']);
}
?>