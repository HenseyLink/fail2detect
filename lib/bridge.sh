#!/usr/bin/env bash
# fail2detect — мост (каскад) между нодами Remnawave.
#
# Клиент подключается к входной ноде (мосту, например в РФ или в белом списке),
# а её Xray отправляет весь трафик через outbound «BRIDGE» на другую (выходную)
# ноду из этой же панели, авторизуясь от имени выбранного или сервисного юзера.
#
# Работает штатными средствами Xray и Remnawave:
#   - в профиле входной ноды добавляется outbound с тегом BRIDGE (VLESS/Trojan)
#   - в конец routing.rules добавляется правило { network: "tcp,udp", outboundTag: "BRIDGE" }
#     (правила BLOCK и DIRECT/RU выше него сохраняют приоритет)

BRIDGE_OUTBOUND_TAG="BRIDGE"

# ---------- сборка outbound и правка конфига ----------

# Собрать Xray outbound JSON (tag: BRIDGE) из inbound выходной ноды + хоста + юзера.
# bridge_outbound_build inbound_json host_addr host_port user_secret [host_json]
bridge_outbound_build() {
    local inb="$1" addr="$2" port="$3" secret="$4" hjson="${5:-}"
    [[ -n "$hjson" ]] || hjson='{}'
    local proto sec priv pub=""
    proto=$(jq -r '.protocol // empty' <<<"$inb")
    sec=$(jq -r '.streamSettings.security // "none"' <<<"$inb")
    if [[ "$sec" == reality ]]; then
        priv=$(jq -r '.streamSettings.realitySettings.privateKey // empty' <<<"$inb")
        [[ -n "$priv" ]] || { err "У выходного inbound нет privateKey для Reality"; return 1; }
        pub=$(x25519_pubkey "$priv")
        [[ -n "$pub" ]] || { err "Не удалось вычислить publicKey из privateKey Reality"; return 1; }
    fi

    jq -n --arg tag "$BRIDGE_OUTBOUND_TAG" --argjson i "$inb" --argjson h "$hjson" \
          --arg addr "$addr" --argjson port "$port" --arg secret "$secret" --arg pub "$pub" '
        ($i.protocol // "") as $proto
        | ($i.streamSettings // {}) as $s
        | ($s.network // "tcp") as $raw_net
        | (if $raw_net == "raw" then "tcp" else $raw_net end) as $net
        | ($s.security // "none") as $sec
        | (($h.sni // "") | if . != "" then . elif $sec == "reality" then ($s.realitySettings.serverNames[0] // "")
            elif $sec == "tls" then ($s.tlsSettings.serverName // "") else "" end) as $sni
        | (($h.fingerprint // "") | if . != "" then . else "chrome" end) as $fp
        | (if $sec == "reality" then {
                security: "reality",
                realitySettings: {
                    serverName: $sni,
                    fingerprint: $fp,
                    publicKey: $pub,
                    shortId: ($s.realitySettings.shortIds[0] // ""),
                    spiderX: ""
                }
           }
           elif $sec == "tls" then {
                security: "tls",
                tlsSettings: ({
                    serverName: $sni,
                    fingerprint: $fp
                } + (if ($h.alpn // "") != "" then {alpn: [($h.alpn)]}
                     elif ($s.tlsSettings.alpn // null) != null then {alpn: $s.tlsSettings.alpn}
                     else {} end))
           }
           else {} end) as $sec_obj
        | (if $net == "xhttp" then {
                xhttpSettings: ({
                    path: (($h.path // "") | if . != "" then . else ($s.xhttpSettings.path // "/") end),
                    mode: ($s.xhttpSettings.mode // "auto")
                } + (if (($h.host // "") != "") then {host: $h.host}
                     elif (($s.xhttpSettings.host // "") != "") then {host: $s.xhttpSettings.host}
                     else {} end))
           }
           elif $net == "grpc" then {
                grpcSettings: {
                    serviceName: (($h.path // "") | if . != "" then . else ($s.grpcSettings.serviceName // "") end)
                }
           }
           elif $net == "ws" then {
                wsSettings: ({
                    path: (($h.path // "") | if . != "" then . else ($s.wsSettings.path // "/") end)
                } + (if (($h.host // "") != "") then {host: $h.host}
                     elif (($s.wsSettings.host // "") != "") then {host: $s.wsSettings.host}
                     else {} end))
           }
           else {} end) as $tr_obj
        | ({network: $net} + $sec_obj + $tr_obj) as $stream
        | if $proto == "vless" then
            (($net == "tcp" and $sec == "reality") as $use_vision | {
                tag: $tag,
                protocol: "vless",
                settings: {
                    vnext: [{
                        address: $addr,
                        port: $port,
                        users: [({
                            id: $secret,
                            encryption: "none"
                        } + (if $use_vision then {flow: "xtls-rprx-vision"} else {} end))]
                    }]
                },
                streamSettings: $stream
            })
          elif $proto == "trojan" then {
                tag: $tag,
                protocol: "trojan",
                settings: {
                    servers: [{
                        address: $addr,
                        port: $port,
                        password: $secret
                    }]
                },
                streamSettings: $stream
          }
          else error("unsupported bridge target protocol: " + $proto) end'
}

# Добавить/обновить мост в JSON-конфиге Xray профиля
bridge_apply_to_config() {   # config_json outbound_json
    jq -c --arg tag "$BRIDGE_OUTBOUND_TAG" --argjson ob "$2" '
        .outbounds = ((.outbounds // [{tag: "DIRECT", protocol: "freedom"}, {tag: "BLOCK", protocol: "blackhole"}])
            | map(select((.tag // "") != $tag)) + [$ob])
        | .routing = (.routing // {})
        | .routing.rules = (((.routing.rules // []) | map(select((.outboundTag // "") != $tag)))
            + [{type: "field", network: "tcp,udp", outboundTag: $tag}])
    ' <<<"$1"
}

# Убрать мост из JSON-конфига Xray профиля (вернуть прямой выход)
bridge_remove_from_config() {   # config_json
    jq -c --arg tag "$BRIDGE_OUTBOUND_TAG" '
        .outbounds = ((.outbounds // []) | map(select((.tag // "") != $tag)))
        | if .routing.rules then
            .routing.rules = (.routing.rules | map(select((.outboundTag // "") != $tag)))
          else . end
    ' <<<"$1"
}

# Краткое описание моста в профиле (пусто, если профиль не мост)
bridge_target_of_config() {   # config_json
    jq -r --arg tag "$BRIDGE_OUTBOUND_TAG" '
        (.outbounds // [])[] | select(.tag == $tag) |
        (.protocol // "?") as $p |
        ((.settings.vnext[0].address // .settings.servers[0].address // "?") + ":" +
         ((.settings.vnext[0].port // .settings.servers[0].port // 0) | tostring)) as $ep |
        ((.streamSettings.network // "tcp") + "/" + (.streamSettings.security // "none")) as $tr |
        (.settings.vnext[0].users[0].id // "") as $u |
        "\($p) → \($ep) (\($tr)\(if $u != "" then ", user " + ($u[0:8]) + "…" else "" end))"
    ' <<<"$1" | head -1
}

# ---------- выбор выходной ноды и юзера в панели ----------

# Список подходящих выходных хостов (VLESS / Trojan):
# host_uuid \037 remark \037 addr \037 port \037 profile_uuid \037 inbound_uuid \037 proto \037 transport \037 profile_name
_bridge_exit_hosts() {   # [exclude_profile_uuid]
    local excl="${1:-}" hosts profs
    hosts=$(rw_api GET /api/hosts) || return 1
    profs=$(rw_api GET /api/config-profiles) || return 1
    # читаем через stdin (jq -rs), а не --argjson: профили с правилами RIPE бывают > 128 КБ
    printf '%s\n%s\n' "$hosts" "$profs" | jq -rs --arg ex "$excl" '
        .[0] as $h | .[1] as $p
        | ($p.response.configProfiles // []) as $ps
        | ($h.response // [])[]
        | select(((.tags // []) | index("F2D_AUTO")) | not)
        | select(.isDisabled != true)
        | (.inbound.configProfileUuid // "") as $pu
        | (.inbound.configProfileInboundUuid // "") as $iu
        | select($pu != "" and $iu != "" and ($ex == "" or $pu != $ex))
        | ($ps[] | select(.uuid == $pu)) as $prof
        | (($prof.inbounds // [])[] | select(.uuid == $iu) | .tag) as $tag
        | (($prof.config.inbounds // [])[] | select(.tag == $tag)) as $inb
        | select($inb.protocol == "vless" or $inb.protocol == "trojan")
        | [.uuid, (.remark // ""), (.address // ""), ((.port // $inb.port // 443) | tostring),
           $pu, $iu, $inb.protocol,
           (($inb.streamSettings.network // "tcp") + "/" + ($inb.streamSettings.security // "none")),
           ($prof.name // "")] | join("\u001f")'
}

# Выбрать выходную ноду (хост) из панели. Выставляет BRIDGE_TARGET_*.
bridge_pick_target() {   # [exclude_profile_uuid]
    local list; list=$(_bridge_exit_hosts "${1:-}") || return 1
    [[ -n "$list" ]] || { warn "В панели нет подходящих выходных нод (VLESS/Trojan) для моста"; return 1; }
    echo "  ${C_BOLD}Выходная нода (куда мост будет отправлять трафик):${C_RESET}"
    local i=0 hu rem addr port pu iu proto tr pname
    while IFS=$'\037' read -r hu rem addr port pu iu proto tr pname; do
        i=$((i + 1))
        printf '  %s%2d.%s %-26s %s:%s  %s%s (%s · %s)%s\n' \
            "$C_YELLOW" "$i" "$C_RESET" "${rem:0:26}" "$addr" "$port" "$C_GRAY" "$proto" "$tr" "$pname" "$C_RESET"
    done <<<"$list"
    local sel=""
    while [[ -z "$sel" ]]; do
        ask "Номер выходного хоста" "1"
        [[ "$REPLY" =~ ^[0-9]+$ ]] && (( REPLY >= 1 && REPLY <= i )) && sel=$(sed -n "${REPLY}p" <<<"$list")
    done
    IFS=$'\037' read -r BRIDGE_TARGET_HUUID BRIDGE_TARGET_REMARK BRIDGE_TARGET_ADDR BRIDGE_TARGET_PORT \
        BRIDGE_TARGET_PUUID BRIDGE_TARGET_IUUID BRIDGE_TARGET_PROTO BRIDGE_TARGET_TR BRIDGE_TARGET_PNAME <<<"$sel"
    BRIDGE_TARGET_HOST=$(rw_api GET /api/hosts | jq -c --arg u "$BRIDGE_TARGET_HUUID" '.response[] | select(.uuid == $u)')
    local prof_json tag
    prof_json=$(rw_api GET "/api/config-profiles/$BRIDGE_TARGET_PUUID") || return 1
    tag=$(jq -r --arg u "$BRIDGE_TARGET_IUUID" '.response.inbounds[]? | select(.uuid == $u) | .tag' <<<"$prof_json" | head -1)
    BRIDGE_TARGET_INBOUND=$(jq -c --arg t "$tag" '.response.config.inbounds[]? | select(.tag == $t)' <<<"$prof_json")
    [[ -n "$BRIDGE_TARGET_INBOUND" ]] || { err "Не найден inbound выходной ноды в профиле"; return 1; }
}

# Найти UUID первого internal squad, в котором есть нужный inbound
_bridge_squad_for_inbound() {   # inbound_uuid
    rw_api GET /api/internal-squads 2>/dev/null | jq -r --arg i "$1" '
        .response.internalSquads[]? | select(([.inbounds[]? | (.uuid // .)] | index($i)) != null) | .uuid' | head -1
}

# Создать сервисного юзера для моста или выбрать существующего.
# Выставляет BRIDGE_USER_NAME, BRIDGE_USER_SECRET (vlessUuid или trojanPassword).
bridge_pick_or_create_user() {   # target_inbound_uuid target_proto [default_node_name]
    local tiu="$1" tproto="$2" dname="${3:-node}"
    local sq; sq=$(_bridge_squad_for_inbound "$tiu")
    if [[ -z "$sq" ]]; then
        warn "Выходной inbound не состоит ни в одном internal squad — добавляю в первый squad…"
        squad_add_inbound "$tiu" >/dev/null 2>&1 || true
        sq=$(_bridge_squad_for_inbound "$tiu")
    fi

    echo
    echo "  ${C_BOLD}Юзер в панели для авторизации моста на выходной ноде:${C_RESET}"
    echo "   1. Создать отдельного сервисного юзера (безлимит, без срока — рекомендуется)"
    echo "   2. Выбрать существующего юзера из панели"
    ask "Вариант" "1"

    if [[ "$REPLY" == 2 ]]; then
        local ujson ulist i=0 uu uname ust uvless utroj usq
        ujson=$(rw_api GET "/api/users?size=100&start=0") || return 1
        ulist=$(jq -r '(.response.users // .response // [])[]? | select(.status == "ACTIVE" or .status == null)
            | [.uuid, .username, (.status // "ACTIVE"), (.vlessUuid // ""), (.trojanPassword // ""),
               (([.activeInternalSquads[]? | (.uuid // .)] ) | join(","))] | join("\u001f")' <<<"$ujson")
        [[ -n "$ulist" ]] || { err "В панели нет активных пользователей"; return 1; }
        while IFS=$'\037' read -r uu uname ust uvless utroj usq; do
            i=$((i + 1))
            printf '  %s%2d.%s %-24s %s%s%s\n' "$C_YELLOW" "$i" "$C_RESET" "${uname:0:24}" "$C_GRAY" "${uvless:0:8}…" "$C_RESET"
        done <<<"$ulist"
        local sel=""
        while [[ -z "$sel" ]]; do
            ask "Номер юзера (или username)" "1"
            if [[ "$REPLY" =~ ^[0-9]+$ ]] && (( REPLY >= 1 && REPLY <= i )); then
                sel=$(sed -n "${REPLY}p" <<<"$ulist")
            else
                sel=$(awk -F$'\037' -v n="$REPLY" '$2 == n {print; exit}' <<<"$ulist")
            fi
        done
        IFS=$'\037' read -r uu uname ust uvless utroj usq <<<"$sel"
        if [[ -n "$sq" && ",$usq," != *",$sq,"* ]]; then
            warn "У юзера «${uname}» нет доступа к squad выходной ноды."
            if confirm "Добавить юзеру «${uname}» этот squad, чтобы выходная нода его пустила?" y; then
                local newsquads
                newsquads=$(jq -nc --arg cur "$usq" --arg add "$sq" '(if $cur == "" then [] else ($cur | split(",")) end) + [$add] | unique')
                rw_api PATCH /api/users "$(jq -nc --arg u "$uu" --argjson s "$newsquads" '{uuid:$u, activeInternalSquads:$s}')" >/dev/null \
                    && ok "Squad добавлен юзеру «${uname}»"
            fi
        fi
        BRIDGE_USER_NAME="$uname"
        if [[ "$tproto" == trojan ]]; then BRIDGE_USER_SECRET="$utroj"; else BRIDGE_USER_SECRET="$uvless"; fi
        [[ -n "$BRIDGE_USER_SECRET" ]] || { err "У юзера «${uname}» не найден ключ для $tproto"; return 1; }
        ok "Юзер моста: ${BRIDGE_USER_NAME}"
        return 0
    fi

    # Вариант 1: создать отдельного сервисного юзера
    local clean; clean=$(tr -cd 'A-Za-z0-9_-' <<<"${dname// /_}" | tr '[:upper:]' '[:lower:]')
    [[ -n "$clean" ]] || clean="node"
    local defuser="bridge_${clean:0:18}"
    ask "Имя сервисного юзера в панели" "$defuser"; local uname="$REPLY"
    local squads_json='[]'
    [[ -n "$sq" ]] && squads_json=$(jq -nc --arg s "$sq" '[$s]')
    local body r
    body=$(jq -nc --arg u "$uname" --argjson sq "$squads_json" '{
        username: $u,
        status: "ACTIVE",
        trafficLimitBytes: 0,
        trafficLimitStrategy: "NO_RESET",
        expireAt: "2099-01-01T00:00:00.000Z",
        description: "fail2detect bridge user",
        activeInternalSquads: $sq
    }')
    r=$(rw_api POST /api/users "$body")
    local uvless utroj
    uvless=$(jq -r '.response.vlessUuid // empty' <<<"$r")
    utroj=$(jq -r '.response.trojanPassword // empty' <<<"$r")
    if [[ -z "$uvless" && -z "$utroj" ]]; then
        # если имя уже занято — пробуем с суффиксом
        local alt="${uname}_$(rand_alnum 3 | tr '[:upper:]' '[:lower:]')"
        warn "Не удалось создать «${uname}» ($(jq -r '.message // "ошибка"' <<<"$r" 2>/dev/null)) — пробую «${alt}»…"
        body=$(jq -c --arg u "$alt" '.username = $u' <<<"$body")
        r=$(rw_api POST /api/users "$body")
        uvless=$(jq -r '.response.vlessUuid // empty' <<<"$r")
        utroj=$(jq -r '.response.trojanPassword // empty' <<<"$r")
        uname="$alt"
    fi
    BRIDGE_USER_NAME="$uname"
    if [[ "$tproto" == trojan ]]; then BRIDGE_USER_SECRET="$utroj"; else BRIDGE_USER_SECRET="$uvless"; fi
    [[ -n "$BRIDGE_USER_SECRET" ]] || { err "Не удалось создать юзера моста: $(jq -c '.message // .' <<<"$r" 2>/dev/null)"; return 1; }
    ok "Создан сервисный юзер «${BRIDGE_USER_NAME}» (безлимит)"
}

# Вопрос при установке новой ноды (`install node` / `node add`).
# Если выбран мост — заполняет BRIDGE_OUTBOUND_JSON и BRIDGE_SUMMARY.
ask_bridge_params() {   # node_name [force_yes]
    local nname="${1:-node}" force="${2:-no}"
    BRIDGE_OUTBOUND_JSON=""; BRIDGE_SUMMARY=""
    local avail; avail=$(_bridge_exit_hosts 2>/dev/null)
    [[ -n "$avail" ]] || { [[ "$force" == yes ]] && warn "В панели пока нет выходных нод — мост можно настроить позже: f2d node bridge"; return 0; }
    echo
    if [[ "$force" != yes ]]; then
        confirm "Настроить эту ноду как мост (весь трафик пойдёт через другую ноду из панели)?" n || return 0
    fi
    bridge_pick_target "" || return 1
    bridge_pick_or_create_user "$BRIDGE_TARGET_IUUID" "$BRIDGE_TARGET_PROTO" "$nname" || return 1
    BRIDGE_OUTBOUND_JSON=$(bridge_outbound_build "$BRIDGE_TARGET_INBOUND" "$BRIDGE_TARGET_ADDR" "$BRIDGE_TARGET_PORT" "$BRIDGE_USER_SECRET" "$BRIDGE_TARGET_HOST") || return 1
    BRIDGE_SUMMARY="${BRIDGE_TARGET_REMARK} (${BRIDGE_TARGET_ADDR}:${BRIDGE_TARGET_PORT}, ${BRIDGE_TARGET_TR}, юзер ${BRIDGE_USER_NAME})"
    ok "Мост подготовлен: трафик пойдёт → ${BRIDGE_SUMMARY}"
}

# ---------- управление мостами на существующих нодах (`f2d node bridge`) ----------

# Безопасно обновить профиль в панели с сохранением привязок activeInbounds, хостов и squad'ов
_bridge_patch_profile() {   # profile_uuid new_config_json
    local puuid="$1" newcfg="$2"
    local prof_before nodes_before hosts_before squads_before r
    prof_before=$(rw_api GET "/api/config-profiles/$puuid") || return 1
    nodes_before=$(rw_api GET /api/nodes 2>/dev/null)
    hosts_before=$(rw_api GET /api/hosts 2>/dev/null)
    squads_before=$(rw_api GET /api/internal-squads 2>/dev/null)

    local -A old_uuid=() new_uuid=()
    local tag u
    while IFS=$'\t' read -r tag u; do [[ -n "$tag" ]] && old_uuid[$tag]="$u"; done \
        < <(jq -r '.response.inbounds[]? | [.tag, .uuid] | @tsv' <<<"$prof_before")

    r=$(rw_api PATCH /api/config-profiles "$(rw_profile_body "$puuid" <<<"$newcfg")")
    jq -e '.response.uuid' >/dev/null <<<"$r" || { err "Профиль не обновлён: $(jq -c '.message // .' <<<"$r" 2>/dev/null)"; return 1; }

    while IFS=$'\t' read -r tag u; do [[ -n "$tag" ]] && new_uuid[$tag]="$u"; done \
        < <(jq -r '.response.inbounds[]? | [.tag, .uuid] | @tsv' <<<"$r")

    # перепривязать ноды, squad'ы и хосты, если панель перегенерировала UUID inbound'ов
    local nu nact nnew ou nuu
    while IFS=$'\t' read -r nu nact; do
        [[ -n "$nu" ]] || continue
        nnew="$nact"
        for tag in "${!old_uuid[@]}"; do
            ou="${old_uuid[$tag]}"; nuu="${new_uuid[$tag]:-}"
            [[ -n "$nuu" && "$ou" != "$nuu" ]] && nnew=$(jq -c --arg o "$ou" --arg n "$nuu" 'map(if . == $o then $n else . end) | unique' <<<"$nnew")
        done
        if [[ "$nnew" != "$nact" ]]; then
            rw_api PATCH /api/nodes "$(jq -nc --arg u "$nu" --arg p "$puuid" --argjson i "$nnew" '{uuid:$u, configProfile:{activeConfigProfileUuid:$p, activeInbounds:$i}}')" >/dev/null
        fi
    done < <(jq -r --arg p "$puuid" '.response[]? | select(.configProfile.activeConfigProfileUuid == $p) | [.uuid, ((.configProfile.activeInbounds // []) | map(.uuid // .) | tojson)] | @tsv' <<<"$nodes_before")

    for tag in "${!old_uuid[@]}"; do
        ou="${old_uuid[$tag]}"; nuu="${new_uuid[$tag]:-}"
        if [[ -n "$nuu" && "$ou" != "$nuu" ]]; then
            local su scur
            while read -r su; do
                [[ -n "$su" ]] || continue
                scur=$(jq -c --arg u "$su" '.response.internalSquads[]? | select(.uuid == $u) | [.inbounds[]? | (.uuid // .)]' <<<"$squads_before")
                jq -e --arg o "$ou" 'index($o)' <<<"$scur" >/dev/null || continue
                rw_api PATCH /api/internal-squads "$(jq -nc --arg u "$su" --argjson i "$(jq -c --arg o "$ou" --arg n "$nuu" 'map(if . == $o then $n else . end) | unique' <<<"$scur")" '{uuid:$u, inbounds:$i}')" >/dev/null
            done < <(jq -r '.response.internalSquads[]?.uuid' <<<"$squads_before")
        fi
    done

    local hu hi niu
    while IFS=$'\t' read -r hu hi; do
        [[ -n "$hu" ]] || continue
        niu="$hi"
        for tag in "${!old_uuid[@]}"; do
            [[ "${old_uuid[$tag]}" == "$hi" && -n "${new_uuid[$tag]:-}" ]] && niu="${new_uuid[$tag]}"
        done
        if [[ "$niu" != "$hi" ]]; then
            rw_api PATCH /api/hosts "$(jq -nc --arg u "$hu" --arg p "$puuid" --arg i "$niu" '{uuid:$u, inbound:{configProfileUuid:$p, configProfileInboundUuid:$i}}')" >/dev/null
        fi
    done < <(jq -r --arg p "$puuid" '.response[]? | select(.inbound.configProfileUuid == $p and ((.tags // []) | index("F2D_AUTO") | not)) | [.uuid, (.inbound.configProfileInboundUuid // "")] | @tsv' <<<"$hosts_before")
    return 0
}

node_bridge_status() {
    rw_need_api || return 1
    title "Мосты (каскад между нодами)"
    local profs u n cfg st any=0
    profs=$(rw_api GET /api/config-profiles) || return 1
    while IFS=$'\t' read -r u n; do
        [[ -n "$u" ]] || continue
        cfg=$(jq -c --arg u "$u" '.response.configProfiles[] | select(.uuid == $u) | .config' <<<"$profs")
        st=$(bridge_target_of_config "$cfg")
        if [[ -n "$st" ]]; then
            printf '  %s◆%s %-26s %s%s%s\n' "$C_GREEN" "$C_RESET" "$n" "$C_CYAN" "$st" "$C_RESET"
            any=1
        else
            printf '  %s·%s %-26s %sпрямой выход (DIRECT)%s\n' "$C_GRAY" "$C_RESET" "$n" "$C_GRAY" "$C_RESET"
        fi
    done < <(jq -r '.response.configProfiles[]? | [.uuid, .name] | @tsv' <<<"$profs")
    ((any)) || info "Мостов пока нет. Настроить: f2d node bridge set"
}

node_bridge() {   # [status|set|off]
    local act="${1:-}"
    if [[ "$act" == status ]]; then node_bridge_status; return; fi
    require_root; rw_need_api || return 1

    if [[ -z "$act" ]]; then
        node_bridge_status
        echo
        echo "   1. ${C_BOLD}Настроить мост${C_RESET} — направить трафик ноды через другую ноду из панели"
        echo "   2. Убрать мост — вернуть прямой выход (DIRECT)"
        echo "   0. Назад"
        ask "Вариант" "1"
        case "$REPLY" in 1) act="set";; 2) act="off";; *) return 0;; esac
    fi

    local profs plist i=0 u n
    profs=$(rw_api GET /api/config-profiles) || return 1
    plist=$(jq -r '.response.configProfiles[]? | [.uuid, .name] | @tsv' <<<"$profs")
    [[ -n "$plist" ]] || { err "В панели нет профилей конфигурации"; return 1; }

    echo
    if [[ "$act" == set ]]; then
        echo "  ${C_BOLD}Входная нода (профиль, который станет мостом):${C_RESET}"
    elif [[ "$act" == off ]]; then
        echo "  ${C_BOLD}С какого профиля убрать мост:${C_RESET}"
    else
        die "node bridge [status|set|off]"
    fi
    while IFS=$'\t' read -r u n; do
        i=$((i + 1))
        local cfg st; cfg=$(jq -c --arg u "$u" '.response.configProfiles[] | select(.uuid == $u) | .config' <<<"$profs")
        st=$(bridge_target_of_config "$cfg")
        printf '  %s%2d.%s %-26s %s%s%s\n' "$C_YELLOW" "$i" "$C_RESET" "$n" "$C_GRAY" "${st:-DIRECT}" "$C_RESET"
    done <<<"$plist"
    local sel=""
    while [[ -z "$sel" ]]; do
        ask "Номер профиля" "1"
        [[ "$REPLY" =~ ^[0-9]+$ ]] && (( REPLY >= 1 && REPLY <= i )) && sel=$(sed -n "${REPLY}p" <<<"$plist")
    done
    local puuid pname curcfg newcfg
    IFS=$'\t' read -r puuid pname <<<"$sel"
    curcfg=$(jq -c --arg u "$puuid" '.response.configProfiles[] | select(.uuid == $u) | .config' <<<"$profs")

    if [[ "$act" == off ]]; then
        newcfg=$(bridge_remove_from_config "$curcfg") || return 1
        _bridge_patch_profile "$puuid" "$newcfg" || return 1
        ok "Профиль «${pname}»: мост убран, трафик идёт напрямую (DIRECT)"
        audit_write NODE_BRIDGE - - - "off: $pname"
        return 0
    fi

    # act == set
    echo
    bridge_pick_target "$puuid" || return 1
    bridge_pick_or_create_user "$BRIDGE_TARGET_IUUID" "$BRIDGE_TARGET_PROTO" "$pname" || return 1
    local ob
    ob=$(bridge_outbound_build "$BRIDGE_TARGET_INBOUND" "$BRIDGE_TARGET_ADDR" "$BRIDGE_TARGET_PORT" "$BRIDGE_USER_SECRET" "$BRIDGE_TARGET_HOST") || return 1
    newcfg=$(bridge_apply_to_config "$curcfg" "$ob") || return 1
    _bridge_patch_profile "$puuid" "$newcfg" || return 1
    ok "Мост настроен: «${pname}» → ${BRIDGE_TARGET_REMARK} (${BRIDGE_TARGET_ADDR}:${BRIDGE_TARGET_PORT}, юзер ${BRIDGE_USER_NAME})"
    info "Панель отправит обновлённый конфиг на входную ноду автоматически (обычно за 5–10 с)."
    audit_write NODE_BRIDGE - - - "set: $pname → $BRIDGE_TARGET_ADDR:$BRIDGE_TARGET_PORT ($BRIDGE_USER_NAME)"
}
