# Design QA — «Сердце»

- Source visual truth: `C:\Users\Soulverg\AppData\Local\Temp\codex-clipboard-c63388e9-3f03-4d7b-ab51-525756a1bb24.png`
- Browser-rendered implementation: `C:\Users\Soulverg\Documents\Codex_REPO\Kristina-Helper-main\heart-implementation.png`
- Combined comparison: `C:\Users\Soulverg\Documents\Codex_REPO\Kristina-Helper-main\heart-design-comparison.png`
- Source pixels: 1122 × 1402.
- Implementation pixels / viewport: 1024 × 764 CSS px, device scale factor 1.
- State: «Сердце» selected, reasoning demonstration active (`THINKING`).
- Primary interactions tested: navigation to «Сердце»; start demonstration; state and CTA label change to «Остановить демонстрацию».
- Console/runtime check: production Vite build completed without errors; browser page remained interactive after state transition; no visible runtime error surface appeared.

## Full-view comparison evidence

The reference is an art-direction concept rather than a screen layout to clone. The implementation intentionally translates its neon blue-violet palette, protective intelligence narrative, glass HUD layers, orbit graphics and central luminous focal point into the existing V.E.R.A. desktop shell. The supplied mascot is not reproduced as page artwork because the requested direction explicitly prioritizes CSS and a strong graphic narrative.

## Focused comparison evidence

The focal region was checked separately in dormant and active states. The central core remains sharp and readable; orbit lines, scan layer and pulse waveform do not obscure the status label. Sidebar navigation was checked with the new selected state and `CONCEPT` badge. No additional crop was required because the full-page capture keeps the complete core, CTAs and specification strip visible.

## Findings

- No actionable P0, P1 or P2 differences remain.
- Typography: display hierarchy, optical weight, line height and gradient emphasis stay legible at the minimum supported desktop width.
- Spacing/layout: two-column composition holds at 1024 px; persistent navigation, CTAs and bottom specification strip remain visible.
- Colors/tokens: the blue-violet-cyan palette follows the reference and the established V.E.R.A. glass system; active state cyan is distinct from dormant gray.
- Image quality/assets: the source image is used as art direction, not copied content. The new visual is CSS-native at device resolution, avoiding raster blur.
- Copy/content: the page states that the feature is a concept, distinguishes simulation from the future LLM connection, and explains user-controlled permissions.

## Comparison history

- Initial browser capture at the visible in-app panel width clipped the far-right edge because the application has a 1024 px minimum width.
- Fix/evidence: captured and inspected the full 1024 px desktop layout; all persistent controls, core visualization and specification cells are visible. No CSS change was required because this matches the Tauri minimum window width.

## Follow-up polish

- P3: when the real reasoning backend is implemented, replace simulated timing with truthful cycle telemetry while preserving the current state language.

## Implementation checklist

- [x] Distinct sidebar entry and active state.
- [x] Dormant and thinking visual states.
- [x] Functional demonstration toggle.
- [x] Disabled future LLM connection affordance.
- [x] Safety and permission narrative.
- [x] Minimum desktop width verified.

final result: passed

# V.E.R.A. — прозрачные панели и боковое меню

## Цель

Сохранить структуру V.E.R.A. и порядок разделов. Применить палитру первого концепта GlassKit, убрать изображение за панелями и выровнять девять кнопок меню. Образцом для размытия отдельных панелей служит реализация TagExplorer.

## Визуальное сравнение

Снимки сделаны на экране «Активные процессы» в WebView2 при 1440 × 980 CSS px, масштаб 100 %, без поиска и выбранного пресета. На парных снимках исходный вариант слева, результат справа. Проверены также состояния «Защита приложений» и «Сердце» с активной строкой меню.

- [Выбранный концепт и результат](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/menu-design.png)
- [Макет исходного варианта](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/vera-lake.png) и [итоговая сборка интерфейса](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/menu-processes-1440.png)
- [Весь экран](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/menu-full.png), [меню в масштабе 1∶1](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/menu-nav.png) и [карточки процессов в масштабе 1∶1](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/menu-detail.png)
- [Минимальное окно 1024 × 700](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/menu-processes-1024.png) и [окно по умолчанию 1280 × 780](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/menu-processes-1280.png)

## Что исправлено

1. В первой итерации воспроизведён [макет с озером](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/first-full.png). После уточнения убраны обои и декоративная заливка окна. [Промежуточная версия](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b38a-b21c-78d1-949f-3382cb46dcec/final-full.png) показывает отдельные панели на однотонном полотне браузера.
2. P2. Пункты создавались разными шаблонами. У «Сердца» и «Защиты приложений» отличались кегль и высота, а подписи и значки не имели общей оси. Теперь все кнопки используют один шаблон, колонки и шрифт 14 px с межстрочным интервалом 20 px и насыщенностью 500. Высота строки 47 px, зазор 5 px. При высоте окна до 760 px включительно эти значения составляют 43 и 4 px. Пояснение помощника и метка CONCEPT сохранились.
3. P2. В предпросмотре шириной 923 px часть правой колонки выходила за видимую область. Снято ограничение минимальной ширины для браузера. В Windows сохранён исходный минимум окна 1024 × 700.

## Проверка

- [x] Сопоставлены координаты, размеры и типографика элементов вне меню на 10 экранах при 1440 × 980, 1280 × 780 и 1024 × 700. Все 4 450 сравнений совпали с исходной версией.
- [x] В 50 состояниях на пяти размерах экрана нет переполнения подписей. Семь проверок меню из `tests/ui_regressions.cjs` отдельно выполнены в WebView2 на пяти размерах и при масштабе 125 % для 1024 × 700. Все прошли.
- [x] В браузере проверены поиск, раскрытие группы процессов, открытие меню пресетов и переходы между разделами. Консоль не показала ошибок.
- [x] Проверена системная композиция в изолированном окне Tauri с демонстрационными данными при масштабе 125 %. Windows подтвердила размытие шести панелей на странице процессов, обновление границ при прокрутке настроек и переход к трём панелям в «Блокировках».

Снимки WebView2 показывают резервный фон. Эффект рабочего стола проверен по состоянию Windows Composition в тестовом окне. Реальный мониторинг процессов не запускался. В системах без поддержки эффекта остаются тёмные панели. В пределах этой проверки открытых замечаний P0–P2 нет.

final result: passed

# V.E.R.A. — окно без рамки и общий нижний край

В системном окне отключены рамка, заголовок и тень. В шапке справа появились кнопки управления окном. Свободная область шапки и логотип служат для перетаскивания. Вызов закрытия сохранён через штатное событие Tauri, поэтому продолжают действовать настройки выхода и сворачивания.

У основного содержимого теперь общая панель с закреплённой нижней подписью. Только на экране процессов над ней есть дополнительный ряд метрик. У «Защиты приложений» и настроек прокручиваются внутренние карточки. Снаружи сохранены прозрачные промежутки. Линия над подписью ровно продолжает линию над статусом подключения.

## Результаты проверки

- В WebView2 проверены десять экранов с пустыми и заполненными списками при 1024 × 700, 1280 × 780 и 1440 × 980. Во всех 60 состояниях совпали верхние, боковые и нижние границы компоновки и линии над подписями. Нижний край расположен в 16 CSS px от края окна. Прокрутка длинных списков и чата доходит до конца внутри панели.
- В браузерном режиме проверены ещё 30 состояний, включая узкий предпросмотр 923 × 781. Отдельно проверены пустой результат поиска, ошибка сети, демонстрация «Сердца» и меню пресетов.
- В изолированном окне Tauri при масштабе Windows 125 % клиентская область совпала с размером окна. Все четыре стороны и четыре угла вернули ожидаемые коды изменения размера. Проверены сворачивание, разворачивание, восстановление и передача запроса на закрытие обработчику. Он скрыл окно. Фоновый мониторинг и защита приложений в этой проверке не запускались.
- В окне Tauri фон прозрачен, Windows Composition подтверждает отдельное размытие для шести панелей процессов и трёх панелей автозапуска. При высоте окна 780 px нижняя граница обеих колонок находится на 764 px. При высоте 700 px она находится на 684 px.

## Материалы

[Автозапуск с тремя строками](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b3d5-62e5-7d50-868c-81124d5fce4e/frameless-startup.png) · [Длинный список](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b3d5-62e5-7d50-868c-81124d5fce4e/sim-full-startup-1280.png) · [Пустые процессы](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b3d5-62e5-7d50-868c-81124d5fce4e/sim-empty-processes-1024.png) · [Проверка окна Windows](C:/Users/Soulverg/.codex/visualizations/2026/12/26/01a2b3d5-62e5-7d50-868c-81124d5fce4e/verified-test.txt)

На снимках показан интерфейс WebView2 с тестовыми данными. Прозрачность рабочего стола проверена отдельно в Tauri. Работающий экземпляр предыдущей сборки оставлен без изменений. Новый исполняемый файл и его ресурсы находятся в `desktop/src-tauri/target/release/frameless`.

final result: passed
