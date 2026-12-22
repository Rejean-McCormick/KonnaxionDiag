# V6.8.1 — mesure indépendante du pare-feu

S07 conserve son backend UFW historique par défaut. Le VPS Konnaxion sélectionne
explicitement `remote.firewall_backend = "kx-iptables-nft-v681"` dans la
configuration de campagne. Ce choix ne dispense d'aucune preuve. Pour cette
plateforme, S07 lit les deux tables filter réelles via le canal SSH autorisé,
confirme le backend nftables, puis vérifie la chaîne INPUT et le contrat exact
pour les deux familles. Une mesure partielle, une chaîne supplémentaire,
une règle plus permissive ou l'absence du DROP produit un échec. Docker
FORWARD DROP et un fichier de configuration ne sont pas des preuves.

Le contrôle des ports internes interdits porte également sur les adresses
concrètes non loopback. Les publications Docker sont contrôlées par
l'inventaire de maintenance et les vérifications natives existantes, car
elles ne passent pas nécessairement par INPUT. Le pare-feu fournisseur n'est
pas attesté par ce contrôle.

Le choix explicite du backend est enregistré dans le contexte de qualification.
Le mode standard ne dégrade ni la signature ni le PEP. S13 reste soumis à la
preuve de restauration applicable; SEC conserve les exigences de preuves
signées. Ne jamais produire un PASS pour une preuve absente, et ne jamais
utiliser une restauration en production pour satisfaire un test.
