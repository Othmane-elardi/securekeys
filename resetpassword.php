<?php

include 'config.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['token'];
    $password = password_hash($_POST['password'], PASSWORD_DEFAULT);

    $stmt = $conn->prepare("SELECT email FROM password_resets WHERE token = ? AND expires_at > NOW()");
    $stmt->bind_param('s', $token);
    $stmt->execute();
    $stmt->store_result();
    $stmt->bind_result($email);
    $stmt->fetch();

if ($stmt->num_rows > 0) {
    $stmt = $conn->prepare("UPDATE users SET password = ?  WHERE email = ?");
    $stmt->bind_param('ss', $password, $email);
    $stmt->execute();

    $stmt = $conn->prepare("DELETE FROM password_resets WHERE email = ?");
    $stmt->bind_param('s', $email);
    $stmt->execute();

    echo "Password has been reset!";
    header("Location: login.php");
} else {
    echo "Invalid or expired token";
}
 $stmt->close();
}
?>
<!DOCTYPE html>
<html lang="fr" data-theme="light">
<head>
    <title>SecureKeys - Nouveau mot de passe</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="auth-container">
        <div class="brand-header">
            <h1 class="app-title">Secure<span>Keys</span></h1>
        </div>

        <form class="auth-form" action="resetpassword.php" method="POST">
            <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
            <input type="hidden" name="token" value="<?= htmlspecialchars($_GET['token'] ?? '') ?>">

            <div class="form-group">
                <label>Nouveau mot de passe</label>
                <div class="password-container">
                    <input type="password" 
                           name="password" 
                           id="newPassword"
                           class="input-field"
                           placeholder="••••••••"
                           required
                           minlength="8">
                    <i class="fas fa-lock input-icon"></i>
                    <button type="button" class="toggle-password">
                        <i class="fas fa-eye"></i>
                    </button>
                </div>
            </div>

            <div class="form-group">
                <label>Confirmer le mot de passe</label>
                <div class="password-container">
                    <input type="password" 
                           name="confirm_password"
                           id="confirmPassword"
                           class="input-field"
                           placeholder="••••••••"
                           required
                           minlength="8">
                    <i class="fas fa-lock input-icon"></i>
                    <button type="button" class="toggle-password">
                        <i class="fas fa-eye"></i>
                    </button>
                </div>
            </div>

            <button type="submit" class="primary-btn">
                <span>Réinitialiser le mot de passe</span>
                <div class="loading-dots">
                    <div></div>
                    <div></div>
                    <div></div>
                </div>
            </button>
        </form>

        <div class="security-badge">
            <i class="fas fa-shield-alt"></i>
            <span>Chiffrement AES-256 & TLS 1.3</span>
        </div>
    </div>

    <!-- Container pour les toasts -->
    <div id="toast-container" class="toast-container"></div>

    <script>
        // Gestion de la visibilité des mots de passe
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

        // Validation en temps réel
        const newPassword = document.getElementById('newPassword');
        const confirmPassword = document.getElementById('confirmPassword');

        function validatePasswords() {
            if (newPassword.value !== confirmPassword.value) {
                confirmPassword.setCustomValidity('Les mots de passe ne correspondent pas');
            } else {
                confirmPassword.setCustomValidity('');
            }
        }

        newPassword.addEventListener('input', validatePasswords);
        confirmPassword.addEventListener('input', validatePasswords);

        // Gestion des toasts (identique aux autres pages)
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