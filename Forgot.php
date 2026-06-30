<?php

include 'config.php';
include 'send_mailer.php';

// Génération du token CSRF
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Vérification CSRF
    if (empty($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Token de sécurité invalide"
        ];
        header("Location: forgot.php");
        exit();
    }

    $email = $_POST['email'];
    $stmt = $conn->prepare("SELECT id FROM users WHERE email = ?");
    $stmt->bind_param('s', $email);
    $stmt->execute();
    $stmt->store_result();

    if ($stmt->num_rows > 0) {
        $token = bin2hex(random_bytes(16));
        $expiry = date("Y-m-d H:i:s", strtotime("+1 hour"));

        $stmt = $conn->prepare("INSERT INTO password_resets (email, token, expires_at) VALUES (?,?,?)");
        $stmt->bind_param('sss', $email, $token, $expiry);
        $stmt->execute();

        $resetLink = "http://localhost/projjject2/project/resetpassword.php?token=$token";
        $subject = "Reset password request";
        $body = "Click <a href='$resetLink'>here</a> to reset your password, this link will expire in 1 hour.";

        sendEmail($email, $subject, $body);
        $_SESSION['toast'] = [
            'type' => 'success',
            'message' => 'Un email de réinitialisation a été envoyé !'
        ];
    } else {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => 'Email non trouvé'
        ];
    }
    
    header("Location: forgot.php");
    exit();
    $stmt->close();
}
?>
<!DOCTYPE html>
<html lang="fr" data-theme="light">
<head>
    <title>SecureKeys - Réinitialisation</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="auth-container">
        <div class="brand-header">
            <h1 class="app-title">Secure<span>Keys</span></h1>
        </div>

        <form class="auth-form" action="Forgot.php" method="POST">
            <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
            <div class="form-group">
                <label>Adresse email</label>
                <div class="password-container">
                    <input type="email" 
                           name="email" 
                           class="input-field"
                           placeholder="exemple@domain.com"
                           required>
                    <i class="fas fa-envelope input-icon"></i>
                </div>
            </div>

            <button type="submit" class="primary-btn">
                <span>Envoyer le lien de réinitialisation</span>
                <div class="loading-dots">
                    <div></div>
                    <div></div>
                    <div></div>
                </div>
            </button>
        </form>

        <div class="auth-links">
            <a href="login.php" class="link">
                <i class="fas fa-arrow-left"></i>
                Retour à la connexion
            </a>
        </div>
    </div>

    <!-- Container pour les toasts -->
    <div id="toast-container" class="toast-container"></div>

    <script>
        function showToast(message, type) {
            const container = document.getElementById('toast-container');
            const toast = document.createElement('div');
            toast.className = `toast toast-${type}`;
            toast.innerHTML = `
                <i class="fas ${type === 'error' ? 'fa-exclamation-circle' : 'fa-check-circle'}"></i>
                ${message}
                <span class="toast-close"><i class="fas fa-times"></i></span>
            `;

            container.appendChild(toast);
            
            setTimeout(() => {
                toast.classList.add('toast-exit');
                setTimeout(() => toast.remove(), 300);
            }, 5000);

            toast.querySelector('.toast-close').addEventListener('click', () => {
                toast.classList.add('toast-exit');
                setTimeout(() => toast.remove(), 300);
            });
        }

        <?php if(isset($_SESSION['toast'])): ?>
            showToast('<?= addslashes($_SESSION['toast']['message']) ?>', '<?= $_SESSION['toast']['type'] ?>');
            <?php unset($_SESSION['toast']); ?>
        <?php endif; ?>
    </script>
</body>
</html>