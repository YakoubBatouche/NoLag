# NoLag status and troubleshooting

## English

The service runs separately from the desktop app. In this build it can report status over a local, access-controlled named pipe, but the signed packet-capture backend is not installed yet. The Connect command therefore remains disabled at the service boundary. No game traffic is redirected by this service version.

Do not test with a competitive game expecting lower ping yet. Use the standalone UDP route probe to compare your PC-to-VPS path, and treat those results as diagnostics only.

## Français

Le service fonctionne séparément de l'application de bureau. Dans cette version, il peut transmettre son état via un canal nommé local protégé par des autorisations. Cependant, le module signé de capture des paquets n'est pas encore installé. La commande Connect est donc refusée par le service. Aucun trafic de jeu n'est redirigé par cette version.

N'utilisez pas encore un jeu compétitif en espérant réduire le ping. L'outil UDP de mesure peut comparer le trajet entre votre PC et un VPS, mais ses résultats restent uniquement diagnostiques.

## العربية

تعمل خدمة NoLag بشكل منفصل عن تطبيق سطح المكتب. في هذه النسخة يمكنها إرسال حالتها عبر قناة محلية محمية بصلاحيات وصول محددة، لكن برنامج التقاط الحزم الموقّع لم يتم تثبيته بعد. لذلك ترفض الخدمة أمر الاتصال Connect، ولا يتم تحويل أي حركة مرور خاصة بالألعاب في هذه النسخة.

لا تختبرها بعد داخل لعبة تنافسية على أساس أنها ستخفض زمن الاستجابة. يمكن استخدام أداة UDP المستقلة لمقارنة المسار بين الحاسوب وخادم VPS، لكن نتائجها تشخيصية فقط.
