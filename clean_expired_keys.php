<?php
require 'config.php';

// Désactive les clés expirées
$conn->query("UPDATE keys_security SET is_active = 0 
             WHERE expires_at IS NOT NULL 
             AND expires_at < NOW() 
             AND is_active = 1");

// Supprime les clés expirées depuis plus d'un mois
$conn->query("DELETE FROM keys_security 
             WHERE expires_at IS NOT NULL 
             AND expires_at < DATE_SUB(NOW(), INTERVAL 1 MONTH)");

echo "Nettoyage des clés expirées terminé.\n";