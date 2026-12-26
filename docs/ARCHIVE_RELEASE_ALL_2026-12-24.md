# Archive de preuve et admission : responsabilités distinctes

Le R3.2 a produit un verdict PASS avec 26 PASS / 2 WARN avant l'échec d'archivage. Une autorisation expirée n'est pas réutilisable. R3.3 a franchi l'installation d'admission mais la confirmation du changement réseau n'est pas acquise.

Nouvelle commande **archive-campaign** : créer un ZIP privé avec les cinq documents natifs et les 28 result.json, sans copie des logs, des arbres pytest-temp, des clés ni des configs. L'outil vérifie la signature Ed25519 avec la clé publique explicitement désignée, l'identité de campagne release-all complète sans continuation, le digest des observations effectivement signé (S14 exclu par le contrat natif) et les octets du ZIP. Le résumé et le résultat S14 sont des métadonnées corrélées, pas des attestations signées séparément.

Exemple depuis ce dépôt, avec son interpréteur et une clé publique de confiance connue :

```powershell
python -B kdiag.py archive-campaign "C:\chemin\current" "C:\archives\campaign.zip" --public-key "C:\chemin\trusted-public.pem"
```

Le dossier cible doit exister. Le ZIP est neuf, ne remplace aucun fichier et conserve la source. Si un échec survient pendant l'écriture, inspecter le ZIP partiel puis choisir une nouvelle destination. L'archive reçoit `ARCHIVED_NOT_ADMITTED`. Elle peut conserver une signature historique expirée : elle ne calcule pas une admission actuelle, ne signe rien, ne renouvelle rien, n'écrit rien au VPS. Les niveaux et résultats peuvent contenir des informations opérationnelles; conserver l'archive en privé. L'archive complète des logs, si nécessaire, relève d'une opération distincte hors du délai d'admission.

Garder le chemin d'admission natif V6.11 (Développement vs Standard/Renforcé) et les procédures V6.11.6/V6.11.8; aucune réutilisation d'un verdict expiré. Pour une mutation ultérieure, mesurer l'identité réellement préparée, obtenir les preuves exigées et le PEP actif, et réconcilier d'abord les opérations incertaines. Les tests de cette commande sont des tests hors ligne, pas des preuves de campagne production.
