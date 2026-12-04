#!/usr/bin/env bash
# fail2detect — шаблоны правил ответов подписки Remnawave (Response Rules / SRR)
# и защита от слива, поддельных клиентов (spoof) и перепродажи подписок.
#
# Правила оцениваются панелью сверху вниз (первое совпадение выигрывает).
# Защита от слива строится на трёх слоях:
#   1) disableSubscriptionAccessByPath=true — закрывает прямой обход по /xray-json, /raw и т.д.
#   2) Отсев ботов, скриптов (curl/python/go/okhttp), пустых UA и фейковых x-hwid
#   3) Белый список клиентов с проверкой HWID-заголовков (x-hwid, x-device-os,
#      x-ver-os, x-device-model) + Default Deny (SOCKET_DROP) в конце + лимит HWID-устройств.

RR_PRESETS=(anti-resell happ-only balanced paranoid)
RR_BACKUP_FILE="${F2D_STATE_DIR}/response-rules.bak.json"

rr_preset_valid() { [[ " ${RR_PRESETS[*]} " == *" $1 "* ]]; }

rr_preset_title() {
    case "$1" in
        anti-resell) echo "Анти-слив (строгий: только HWID-клиенты + блок ботов/spoof + браузер)";;
        happ-only)   echo "Только Happ (максимум от перепродажи: Happ + строгий HWID + браузер)";;
        balanced)    echo "Сбалансированный (популярные Xray/Mihomo/Sing-box клиенты + блок ботов)";;
        paranoid)    echo "Параноидальный (только HWID-клиенты, даже браузеры → SOCKET_DROP)";;
        *) echo "$1";;
    esac
}

# Собрать JSON объекта responseRules для выбранного шаблона.
# Аргументы: preset [xray_json_template_name]
rr_preset_json() {
    local preset="$1" tpl="${2:-}"
    rr_preset_valid "$preset" || { err "Неизвестный шаблон правил ответов: $preset"; return 1; }
    jq -n --arg preset "$preset" --arg tpl "$tpl" '
        def mod: if $tpl != "" then {subscriptionTemplate: $tpl} else {} end;
        def cond($h; $op; $v): {headerName: $h, operator: $op, value: $v, caseSensitive: false};
        def hwid_strict: [
            cond("x-hwid"; "REGEX"; "^[A-Za-z0-9_-]{8,64}$"),
            cond("x-device-os"; "REGEX"; "^(ios|android|windows|macos|linux|tvos|ipados|openwrt)$"),
            cond("x-ver-os"; "REGEX"; ".+"),
            cond("x-device-model"; "REGEX"; ".+")
        ];
        def rule_drop_empty: {
            name: "F2D: Drop empty User-Agent",
            description: "Блок запросов без User-Agent (скрипты и сканеры)",
            enabled: true,
            operator: "OR",
            conditions: [ cond("user-agent"; "REGEX"; "^[[:space:]]*$") ],
            responseType: "SOCKET_DROP"
        };
        def rule_drop_bots: {
            name: "F2D: Drop scrapers and CLI",
            description: "Блок curl, wget, python, go-http, okhttp, парсеров и самописных клиентов (remna/gate/sync/parser/reverse)",
            enabled: true,
            operator: "OR",
            conditions: [
                cond("user-agent"; "REGEX"; "(curl|wget|python|requests|aiohttp|httpx|go-http-client|axios|node-fetch|undici|okhttp|scrapy|scrape|postman|insomnia|httpie|libwww|lwp-|php/|ruby|java/|powershell|aria2|bot|spider|crawler|headless|selenium|puppeteer|playwright|remnawave|remna|gate|sync|parser|reverse|resell|fetcher|collector)")
            ],
            responseType: "SOCKET_DROP"
        };
        def rule_drop_fake_hwid: {
            name: "F2D: Drop spoofed HWID",
            description: "Блок поддельных/заглушечных x-hwid (test, spoof, remna, gate, sync, parser, reverse, 000000)",
            enabled: true,
            operator: "OR",
            conditions: [
                cond("x-hwid"; "REGEX"; "(^(0+|1+|123456.*|test.*|fake.*|spoof.*|null|none|undefined|unknown|default|admin|resell.*)$|remnawave|remna|gate|sync|parser|reverse)"),
                cond("x-hwid"; "REGEX"; "^.{1,7}$")
            ],
            responseType: "SOCKET_DROP"
        };
        def rule_drop_fake_model: {
            name: "F2D: Drop emulators and spoof models",
            description: "Блок эмуляторов (sdk_gphone, Android SDK, BlueStacks, Waydroid), VM (QEMU/VMware/VBox) и spoof-моделей",
            enabled: true,
            operator: "OR",
            conditions: [
                cond("x-device-model"; "REGEX"; "(sdk_g?phone|google_sdk|android sdk|emulator|aosp on|ranchu|goldfish|cuttlefish|genymotion|bluestacks|ldplayer|memu|nox|waydroid|vmware|virtualbox|vbox|qemu|kvm|bochs|hyper-v|virtual machine|standard pc|docker|container|generic|unknown|default|null|none|undefined|test|fake|spoof|localhost|remnawave|remna|gate|sync|parser|reverse)")
            ],
            responseType: "SOCKET_DROP"
        };
        def rule_happ_strict: {
            name: "F2D: Happ (strict HWID)",
            description: "Happ с обязательными заголовками устройства (x-hwid, os, ver, model)",
            enabled: true,
            operator: "AND",
            conditions: ([ cond("user-agent"; "REGEX"; "^happ/") ] + hwid_strict),
            responseType: "XRAY_JSON",
            responseModifications: mod
        };
        def rule_v2raytun_strict: {
            name: "F2D: v2RayTun (strict HWID)",
            description: "v2RayTun с обязательными заголовками устройства",
            enabled: true,
            operator: "AND",
            conditions: ([ cond("user-agent"; "REGEX"; "^v2raytun/") ] + hwid_strict),
            responseType: "XRAY_JSON",
            responseModifications: mod
        };
        def rule_mihomo_strict: {
            name: "F2D: Mihomo HWID clients",
            description: "Koala Clash / FlClash / Clash Verge с обязательными HWID-заголовками",
            enabled: true,
            operator: "AND",
            conditions: ([ cond("user-agent"; "REGEX"; "(koala|flclash|clash-verge|clash\\.meta|mihomo)") ] + hwid_strict),
            responseType: "MIHOMO"
        };
        def rule_happ_soft: {
            name: "F2D: Happ",
            description: "Клиент Happ (Xray JSON)",
            enabled: true,
            operator: "OR",
            conditions: [ cond("user-agent"; "CONTAINS"; "happ") ],
            responseType: "XRAY_JSON",
            responseModifications: mod
        };
        def rule_v2raytun_soft: {
            name: "F2D: v2RayTun",
            description: "Клиент v2RayTun (Xray JSON)",
            enabled: true,
            operator: "OR",
            conditions: [ cond("user-agent"; "CONTAINS"; "v2raytun") ],
            responseType: "XRAY_JSON",
            responseModifications: mod
        };
        def rule_xray_clients: {
            name: "F2D: Xray clients",
            description: "v2rayNG, v2rayN, Streisand, Shadowrocket, V2Box, Nekoray",
            enabled: true,
            operator: "OR",
            conditions: [
                cond("user-agent"; "REGEX"; "(v2rayng|v2rayn|streisand|shadowrocket|v2box|nekoray|nekobox|foXray|foxray|incy)")
            ],
            responseType: "XRAY_BASE64"
        };
        def rule_mihomo_clients: {
            name: "F2D: Mihomo / Clash clients",
            description: "FlClash, Koala Clash, Clash Verge, Mihomo, Stash",
            enabled: true,
            operator: "OR",
            conditions: [
                cond("user-agent"; "REGEX"; "(flclash|koala|clash-verge|clash\\.meta|mihomo|stash|clash)")
            ],
            responseType: "MIHOMO"
        };
        def rule_singbox_clients: {
            name: "F2D: Sing-box clients",
            description: "Hiddify, Karing, SFA/SFI, Sing-box",
            enabled: true,
            operator: "OR",
            conditions: [
                cond("user-agent"; "REGEX"; "(hiddify|karing|sing-?box|^sfa|^sfi)")
            ],
            responseType: "SINGBOX"
        };
        def rule_browser: {
            name: "F2D: Browsers (HTML page)",
            description: "Браузеры получают только HTML-страницу подписки без сырых конфигов",
            enabled: true,
            operator: "OR",
            conditions: [
                cond("user-agent"; "REGEX"; "(mozilla/5\\.0|chrome/|safari/|firefox/|edg/|opera|opr/)")
            ],
            responseType: "BROWSER"
        };
        def rule_default_drop: {
            name: "F2D: Default Deny (anti-spoof)",
            description: "Сброс всех неизвестных, самописных и подделанных клиентов",
            enabled: true,
            operator: "OR",
            conditions: [ cond("user-agent"; "REGEX"; ".*") ],
            responseType: "SOCKET_DROP"
        };
        def rule_default_block: {
            name: "F2D: Default Block (403)",
            description: "Запрет всех неизвестных и самописных клиентов",
            enabled: true,
            operator: "OR",
            conditions: [ cond("user-agent"; "REGEX"; ".*") ],
            responseType: "BLOCK"
        };

        {
            version: "1",
            settings: { disableSubscriptionAccessByPath: true },
            rules: (
                if $preset == "anti-resell" then [
                    rule_drop_empty, rule_drop_bots, rule_drop_fake_hwid, rule_drop_fake_model,
                    rule_happ_strict, rule_v2raytun_strict, rule_mihomo_strict,
                    rule_browser, rule_default_drop
                ]
                elif $preset == "happ-only" then [
                    rule_drop_empty, rule_drop_bots, rule_drop_fake_hwid, rule_drop_fake_model,
                    rule_happ_strict,
                    rule_browser, rule_default_drop
                ]
                elif $preset == "balanced" then [
                    rule_drop_empty, rule_drop_bots,
                    rule_happ_soft, rule_v2raytun_soft, rule_xray_clients,
                    rule_mihomo_clients, rule_singbox_clients,
                    rule_browser, rule_default_block
                ]
                elif $preset == "paranoid" then [
                    rule_drop_empty, rule_drop_bots, rule_drop_fake_hwid, rule_drop_fake_model,
                    rule_happ_strict, rule_v2raytun_strict, rule_mihomo_strict,
                    rule_default_drop
                ]
                else [] end
            )
        } | .rules |= map(if (.responseModifications // null) == {} then del(.responseModifications) else . end)'
}

# Добавить кастомное правило в начало списка (выше Default Deny)
rr_add_custom_rule_to_json() {   # current_rr_json name header op value resp_type
    jq -c --arg name "$2" --arg h "$3" --arg op "$4" --arg val "$5" --arg rt "$6" '
        .version = (.version // "1")
        | .settings = (.settings // {disableSubscriptionAccessByPath: true})
        | .rules = ([{
            name: $name,
            enabled: true,
            operator: "AND",
            conditions: [{headerName: $h, operator: $op, value: $val, caseSensitive: false}],
            responseType: $rt
          }] + (.rules // []))' <<<"$1"
}

# ---------- работа с API панели (/api/subscription-settings) ----------

rr_status() {
    rw_need_api || return 1
    title "Правила ответов подписки (Response Rules)"
    local s; s=$(rw_api GET /api/subscription-settings) || return 1
    local uuid; uuid=$(jq -r '.response.uuid // empty' <<<"$s")
    [[ -n "$uuid" ]] || { err "Не удалось получить /api/subscription-settings"; return 1; }

    local by_path hwid_en hwid_lim n
    by_path=$(jq -r '.response.responseRules.settings.disableSubscriptionAccessByPath // false' <<<"$s")
    hwid_en=$(jq -r '.response.hwidSettings.enabled // false' <<<"$s")
    hwid_lim=$(jq -r '.response.hwidSettings.fallbackDeviceLimit // 0' <<<"$s")
    n=$(jq -r '(.response.responseRules.rules // []) | length' <<<"$s")

    printf '  %-34s %s\n' "Обход по прямому пути (/raw, /json):" \
        "$( [[ "$by_path" == true ]] && echo "${C_GREEN}закрыт${C_RESET}" || echo "${C_YELLOW}открыт (уязвимо к обходу)${C_RESET}" )"
    printf '  %-34s %s\n' "Лимит устройств HWID:" \
        "$( [[ "$hwid_en" == true ]] && echo "${C_GREEN}включён (по умолчанию: ${hwid_lim} устр.)${C_RESET}" || echo "${C_YELLOW}выключен (возможна перепродажа)${C_RESET}" )"
    printf '  %-34s %s\n' "Активных правил ответов:" "$n"

    if (( n > 0 )); then
        echo
        local i=0 name en rt ops
        while IFS=$'\t' read -r name en rt ops; do
            i=$((i + 1))
            local mark="${C_GREEN}●${C_RESET}"; [[ "$en" != true ]] && mark="${C_GRAY}○${C_RESET}"
            printf '  %s %2d. %-30s → %-12s %s(%s)%s\n' "$mark" "$i" "${name:0:30}" "$rt" "$C_GRAY" "$ops" "$C_RESET"
        done < <(jq -r '(.response.responseRules.rules // [])[] | [
            (.name // "—"), ((.enabled // false)|tostring), (.responseType // "?"),
            ((.conditions // []) | map(.headerName + " " + .operator) | join(", "))
        ] | @tsv' <<<"$s")
    else
        echo
        info "Правила ответов не настроены. Быстрая защита от слива: f2d rr apply anti-resell"
    fi
}

rr_hwid_setup() {   # [limit|off]
    require_root; rw_need_api || return 1
    local arg="${1:-}" s uuid cur_en cur_lim
    s=$(rw_api GET /api/subscription-settings) || return 1
    uuid=$(jq -r '.response.uuid // empty' <<<"$s")
    [[ -n "$uuid" ]] || { err "Не удалось получить /api/subscription-settings"; return 1; }
    cur_en=$(jq -r '.response.hwidSettings.enabled // false' <<<"$s")
    cur_lim=$(jq -r '.response.hwidSettings.fallbackDeviceLimit // 3' <<<"$s")

    if [[ -z "$arg" ]]; then
        echo
        echo "  ${C_BOLD}Лимит устройств по HWID (главная защита от раздачи/перепродажи):${C_RESET}"
        echo "  Ограничивает число уникальных устройств на одну подписку."
        echo "  Сейчас: $( [[ "$cur_en" == true ]] && echo "включён, лимит ${cur_lim} устр." || echo "выключен" )"
        ask "Лимит устройств по умолчанию (1–20, или off — выключить)" "${cur_lim:-3}"
        arg="$REPLY"
    fi

    local new_hwid
    if [[ "$arg" == off || "$arg" == no || "$arg" == 0 ]]; then
        new_hwid=$(jq -c '(.response.hwidSettings // {}) + {enabled: false}' <<<"$s")
    else
        [[ "$arg" =~ ^[0-9]+$ ]] && (( arg >= 1 && arg <= 100 )) || die "Укажите число от 1 до 100 или off"
        new_hwid=$(jq -c --argjson lim "$arg" '(.response.hwidSettings // {}) + {enabled: true, fallbackDeviceLimit: $lim}' <<<"$s")
    fi

    local r
    r=$(rw_api PATCH /api/subscription-settings "$(jq -nc --arg u "$uuid" --argjson h "$new_hwid" '{uuid: $u, hwidSettings: $h}')")
    if jq -e '.response.uuid' >/dev/null 2>&1 <<<"$r"; then
        if [[ "$arg" == off || "$arg" == no || "$arg" == 0 ]]; then
            ok "Лимит устройств HWID выключен"
            audit_write RESP_RULES - - - "hwid: off"
        else
            ok "Лимит устройств HWID включён: максимум ${arg} устр. на подписку"
            audit_write RESP_RULES - - - "hwid: limit=$arg"
        fi
    else
        err "Не удалось обновить hwidSettings: $(jq -c '.message // .' <<<"$r" 2>/dev/null)"
        return 1
    fi
}

rr_apply() {   # preset [--yes]
    local preset="${1:-}" yes="${2:-}"
    if [[ -z "$preset" ]]; then
        title "Выбор шаблона правил ответов"
        local i=0 p
        for p in "${RR_PRESETS[@]}"; do
            i=$((i + 1))
            printf '  %s%d.%s %-13s %s%s%s\n' "$C_YELLOW" "$i" "$C_RESET" "$p" "$C_GRAY" "$(rr_preset_title "$p")" "$C_RESET"
        done
        echo
        echo "  ${C_GRAY}Совет от перепродажи: выберите 1 (anti-resell) + включите лимит HWID (3–5 устройств).${C_RESET}"
        ask "Шаблон" "1"
        [[ "$REPLY" =~ ^[0-9]+$ ]] && preset="${RR_PRESETS[REPLY - 1]:-}" || preset="$REPLY"
    fi
    rr_preset_valid "$preset" || die "Неизвестный шаблон: $preset (доступны: ${RR_PRESETS[*]})"

    require_root; rw_need_api || return 1
    local s uuid cur_rr
    s=$(rw_api GET /api/subscription-settings) || return 1
    uuid=$(jq -r '.response.uuid // empty' <<<"$s")
    [[ -n "$uuid" ]] || { err "Не удалось получить /api/subscription-settings"; return 1; }
    cur_rr=$(jq -c '.response.responseRules // {}' <<<"$s")

    # если у пользователя настроен шаблон балансировщика, не подменяем — используем стандартный
    local rr_json
    rr_json=$(rr_preset_json "$preset") || return 1

    echo
    info "Будут применены правила шаблона «${preset}»:"
    jq -r '.rules[] | "    • " + .name + " → " + .responseType' <<<"$rr_json"
    echo
    if [[ "$yes" != --yes && -t 0 ]]; then
        confirm "Применить шаблон «${preset}» в панели? (текущие правила сохранятся в копию)" y || return 0
    fi

    # сохранить копию для быстрого отката
    ensure_dirs
    printf '%s\n' "$cur_rr" > "$RR_BACKUP_FILE"
    chmod 600 "$RR_BACKUP_FILE" 2>/dev/null || true

    local r
    r=$(rw_api PATCH /api/subscription-settings "$(jq -nc --arg u "$uuid" --argjson rr "$rr_json" '{uuid: $u, responseRules: $rr}')")
    if jq -e '.response.uuid' >/dev/null 2>&1 <<<"$r"; then
        ok "Шаблон правил ответов «${preset}» применён (копия старых: $RR_BACKUP_FILE)"
        audit_write RESP_RULES - - - "apply: $preset"
    else
        err "Панель отвергла правила: $(jq -c '.message // .' <<<"$r" 2>/dev/null)"
        return 1
    fi

    # для строгих анти-слив шаблонов сразу предложить включить HWID-лимит, если он выключен
    if [[ "$preset" == anti-resell || "$preset" == happ-only || "$preset" == paranoid ]] && [[ -t 0 ]]; then
        local hwid_en; hwid_en=$(jq -r '.response.hwidSettings.enabled // false' <<<"$s")
        if [[ "$hwid_en" != true ]]; then
            echo
            warn "Лимит устройств HWID сейчас выключен — без него один юзер с валидным клиентом всё равно может делиться ссылкой."
            confirm "Включить лимит устройств HWID прямо сейчас?" y && rr_hwid_setup
        fi
    fi
}

rr_add_custom() {
    require_root; rw_need_api || return 1
    title "Добавить своё правило ответа"
    local s uuid cur_rr
    s=$(rw_api GET /api/subscription-settings) || return 1
    uuid=$(jq -r '.response.uuid // empty' <<<"$s")
    [[ -n "$uuid" ]] || { err "Не удалось получить /api/subscription-settings"; return 1; }
    cur_rr=$(jq -c '.response.responseRules // {version:"1", settings:{disableSubscriptionAccessByPath:true}, rules:[]}' <<<"$s")

    ask "Название правила" "Block custom UA"; local name="$REPLY"
    echo "  Заголовок: 1. user-agent  2. x-hwid  3. x-device-os  4. другой"
    ask "Заголовок" "1"
    local hdr="user-agent"
    case "$REPLY" in 2) hdr="x-hwid";; 3) hdr="x-device-os";; 4) ask "Имя заголовка" "user-agent"; hdr="$REPLY";; esac
    echo "  Оператор: 1. CONTAINS  2. EQUALS  3. REGEX  4. NOT_CONTAINS  5. STARTS_WITH"
    ask "Оператор" "1"
    local op="CONTAINS"
    case "$REPLY" in 2) op="EQUALS";; 3) op="REGEX";; 4) op="NOT_CONTAINS";; 5) op="STARTS_WITH";; esac
    ask "Значение (строка или regex)" ""; local val="$REPLY"
    [[ -n "$val" ]] || { warn "Пустое значение — отменено"; return 0; }
    echo "  Ответ: 1. SOCKET_DROP  2. BLOCK (403)  3. XRAY_JSON  4. XRAY_BASE64  5. MIHOMO  6. BROWSER"
    ask "Тип ответа" "1"
    local rt="SOCKET_DROP"
    case "$REPLY" in 2) rt="BLOCK";; 3) rt="XRAY_JSON";; 4) rt="XRAY_BASE64";; 5) rt="MIHOMO";; 6) rt="BROWSER";; esac

    ensure_dirs; printf '%s\n' "$cur_rr" > "$RR_BACKUP_FILE"
    local new_rr r
    new_rr=$(rr_add_custom_rule_to_json "$cur_rr" "$name" "$hdr" "$op" "$val" "$rt") || return 1
    r=$(rw_api PATCH /api/subscription-settings "$(jq -nc --arg u "$uuid" --argjson rr "$new_rr" '{uuid: $u, responseRules: $rr}')")
    if jq -e '.response.uuid' >/dev/null 2>&1 <<<"$r"; then
        ok "Правило «${name}» добавлено в начало списка (${hdr} ${op} «${val}» → ${rt})"
        audit_write RESP_RULES - - - "add: $name ($rt)"
    else
        err "Панель отвергла правило: $(jq -c '.message // .' <<<"$r" 2>/dev/null)"
        return 1
    fi
}

rr_rollback() {
    require_root; rw_need_api || return 1
    [[ -s "$RR_BACKUP_FILE" ]] || { err "Копия прошлых правил не найдена ($RR_BACKUP_FILE)"; return 1; }
    local s uuid prev r
    s=$(rw_api GET /api/subscription-settings) || return 1
    uuid=$(jq -r '.response.uuid // empty' <<<"$s")
    prev=$(<"$RR_BACKUP_FILE")
    r=$(rw_api PATCH /api/subscription-settings "$(jq -nc --arg u "$uuid" --argjson rr "$prev" '{uuid: $u, responseRules: $rr}')")
    jq -e '.response.uuid' >/dev/null 2>&1 <<<"$r" \
        && { ok "Предыдущие правила ответов восстановлены"; audit_write RESP_RULES - - - "rollback"; } \
        || { err "Не удалось восстановить: $(jq -c '.message // .' <<<"$r" 2>/dev/null)"; return 1; }
}

rr_clear() {
    require_root; rw_need_api || return 1
    confirm "Очистить все правила ответов в панели?" n || return 0
    local s uuid cur_rr empty_rr r
    s=$(rw_api GET /api/subscription-settings) || return 1
    uuid=$(jq -r '.response.uuid // empty' <<<"$s")
    cur_rr=$(jq -c '.response.responseRules // {}' <<<"$s")
    ensure_dirs; printf '%s\n' "$cur_rr" > "$RR_BACKUP_FILE"
    empty_rr='{"version":"1","settings":{"disableSubscriptionAccessByPath":false},"rules":[]}'
    r=$(rw_api PATCH /api/subscription-settings "$(jq -nc --arg u "$uuid" --argjson rr "$empty_rr" '{uuid: $u, responseRules: $rr}')")
    jq -e '.response.uuid' >/dev/null 2>&1 <<<"$r" \
        && { ok "Правила ответов очищены (копия сохранена: $RR_BACKUP_FILE)"; audit_write RESP_RULES - - - "clear"; } \
        || { err "Не удалось очистить: $(jq -c '.message // .' <<<"$r" 2>/dev/null)"; return 1; }
}

rr_menu() {
    while true; do
        banner
        echo "  ${C_BOLD}Правила ответов подписки (защита от слива и перепродажи)${C_RESET}"
        menu_item 1 "Текущее состояние правил и HWID-лимита"
        menu_item 2 "Применить готовый шаблон (anti-resell / happ-only / balanced / paranoid)"
        menu_item 3 "Настроить лимит устройств HWID (защита от раздачи подписки)"
        menu_item 4 "Добавить своё правило (User-Agent / x-hwid / заголовок)"
        menu_item 5 "Показать JSON шаблона (без применения)"
        menu_item 6 "Откатить к прошлым правилам"
        menu_item 7 "Очистить все правила ответов"
        menu_item 0 "Назад"
        ask "Выбор" ""
        case "$REPLY" in
            1) rr_status;;
            2) rr_apply;;
            3) rr_hwid_setup;;
            4) rr_add_custom;;
            5) ask "Шаблон (anti-resell / happ-only / balanced / paranoid)" "anti-resell"
               rr_preset_json "$REPLY" | jq .;;
            6) rr_rollback;;
            7) rr_clear;;
            0|q|"") return;;
        esac
        pause
    done
}

rr_cli() {
    case "${1:-status}" in
        status)   rr_status;;
        apply)    shift; rr_apply "$@";;
        hwid)     shift; rr_hwid_setup "${1:-}";;
        add)      rr_add_custom;;
        show)     rr_preset_json "${2:-anti-resell}" | jq .;;
        rollback) rr_rollback;;
        clear)    rr_clear;;
        menu)     rr_menu;;
        *) die "response-rules status | apply [anti-resell|happ-only|balanced|paranoid] | hwid [N|off] | add | show <шаблон> | rollback | clear";;
    esac
}
