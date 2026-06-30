<?php
function getLocationFromIP($ip) {
    if (in_array($ip, ['::1', '127.0.0.1'])) {
        return 'Localhost';
    }
    
    // Utilisation de l'API ipapi.co (gratuit jusqu'à 1000 requêtes/mois)
    $details = @json_decode(file_get_contents("http://ipapi.co/{$ip}/json/"));
    if ($details && !isset($details->error)) {
        return $details->city . ', ' . $details->country_name;
    }
    
    return 'Localisation inconnue';
}

// Puis remplacer $location par :
$location = getLocationFromIP($row['ip_address']);
?>