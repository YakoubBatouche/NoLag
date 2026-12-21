# NoLag status and troubleshooting

## English

The Windows service now has a real Connect/Disconnect lifecycle. Connect verifies the WinDivert runtime and the coordinator-signed session provision, authenticates to the configured relay, waits for selected-game UDP flows, then starts the exact-flow NETWORK bridge. Disconnect and service shutdown stop the bridge.

This source checkout is not yet a ready-to-install real-game product. It does not include the driver binaries, a deployed relay, a production game allowlist or a signed installer. A valid session provision and all matching relay settings are required. Never interpret the dashboard's route estimates or simulated browser UI as proof of lower ping.

Do not test with a primary competitive account until physical Windows capture, normal-network restoration, anti-cheat compatibility and failure recovery have been reviewed.

## Français

Le service Windows dispose maintenant d'un véritable cycle Connect/Disconnect. La commande Connect vérifie le runtime WinDivert et la provision de session signée, établit le tunnel authentifié vers le relais configuré, attend les flux UDP du jeu sélectionné puis démarre le pont NETWORK limité à ces flux. Disconnect et l'arrêt du service ferment ce pont.

Ce dépôt source n'est pas encore un produit prêt à installer et à tester dans un vrai jeu. Les fichiers du pilote, le relais déployé, la liste d'autorisation du jeu et l'installateur signé ne sont pas fournis. Une provision valide et une configuration cohérente du relais sont indispensables. Les estimations de l'interface et la simulation navigateur ne prouvent pas une baisse du ping.

N'effectuez pas de test sur un compte compétitif principal avant validation de la capture Windows, du rétablissement du réseau normal, de la compatibilité anti-cheat et de la récupération après panne.

## العربية

توفّر خدمة Windows الآن دورة اتصال وقطع اتصال فعلية. يتحقق أمر Connect من ملفات WinDivert ومن جلسة موقّعة من جهة التنسيق، ثم ينشئ نفقاً موثّقاً إلى خادم الترحيل، وينتظر تدفّقات UDP الخاصة باللعبة المختارة، وبعدها يشغّل جسر NETWORK لهذه التدفقات فقط. يقوم Disconnect وإيقاف الخدمة بإغلاق الجسر.

لكن نسخة المصدر هذه ليست بعد منتجاً جاهزاً للتثبيت والاختبار داخل لعبة حقيقية. ملفات برنامج التشغيل وخادم الترحيل المنشور وقائمة عناوين اللعبة والمثبّت الموقّع غير متوفرة هنا. يلزم توفير جلسة موقّعة صحيحة وإعدادات متطابقة على الخادم. لا تعتبر تقديرات الواجهة أو محاكاة المتصفح دليلاً على انخفاض الـ ping.

لا تختبره بحسابك التنافسي الأساسي قبل التحقق من التقاط الحزم على Windows، واستعادة الاتصال الطبيعي، والتوافق مع أنظمة مكافحة الغش، والتعافي من الأعطال.
