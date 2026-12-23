# V6.11.6 — Continuation de campagne après expiration de la Gate

Sur la candidate du 20 décembre : N00–N11 PASS, 13 contrôles S PASS, deux WARN
acceptés au niveau des constats, S14 FAIL. S09 émise 10:11:50 expire 10:26:50;
S14 lancé 10:54:50. La preuve intacte, devenue trop vieille, ne contribue plus
au ReleaseSet. SEC-29/33 et les dispositions liées au digest exact échouent alors.

## Reprise native, sans autorisation périmée
1. Vérifier le verdict BLOCKED signé par l'autorité déjà approuvée, le digest
   de tous les constats originaux, le profil explicite DEVELOPMENT, le run
   complet, le sujet mesuré indépendamment et la configuration signée.
2. Conserver les résultats N00–N11 originaux intacts (même run_id, mêmes
   dates, aucune réécriture de PASS). Durée maximale de continuation : 24 h
   depuis le début de la campagne, aucun changement de source ni de sujet.
   Le mécanisme ne s'applique qu'à l'échec exact d'expiration observé.
3. Exécuter les contrôles S00–S14 à nouveau; S05 sans maintenance dans cette
   reprise, S13 validation de la sauvegarde/exercice existants (pas de nouveau
   restore). Réutiliser une disposition signée seulement si elle reste valide
   pour le même fingerprint et le même ReleaseSet. Demander une revue si
   un constat a réellement changé.
4. Après la revue humaine, réexécuter le producteur Gate et S09 native juste
   avant S14. Inscrire le rapport de continuation dans le nouveau verdict
   signé (ancien digest, résultats retenus, niveaux réexécutés).
5. L'autorisation et le nonce sont produits par le moteur natif, à neuf. PEP
   inchangé; vérification indépendante de la capsule et de l'admission avant
   activation. Aucun collage de résultats provenant d'autres campagnes.
6. Les preuves historiques ne sont pas modifiées. Ne jamais prolonger le TTL
   de 900 secondes, réhorodater une preuve, forcer PASS, reconstruire la
   capsule ni répéter une action POST dont le résultat est incertain.

Pour l'IA : déboguer d'abord l'ordre des opérations, non la sécurité.
Faire évoluer Capsule Manager vers la reprise native intégrée et un seul
bouton. Profil DEVELOPMENT demeure explicitement non qualifié Standard.
