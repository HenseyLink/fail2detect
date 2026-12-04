#!/usr/bin/env bash
# fail2detect — GeoCheck: в какой стране этот IP видят сервисы, AI, CDN и гео-базы.
#
# Каждый сервис сам решает, «откуда» пришёл клиент: у одних это MaxMind, у
# других своя база, у третьих — регион аккаунта или ближайший узел CDN. Если
# хоть один важный сервис видит не ту страну, что остальные, клиенты ноды
# получат чужой регион (каталог, цены, блокировки).
#
# Способы узнать регион у сервисов (публичные эндпоинты и публичные ключи
# веб-клиентов) вдохновлены ipregion — https://github.com/vernette/ipregion
# (MIT, © vernette). Код и интерфейс написаны заново для fail2detect.

GR_UA="Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
GR_NA="N/A"; GR_DENIED="Отказано"; GR_RATE="Лимит"; GR_ERR="Ошибка"

# публичные ключи веб-клиентов сервисов
GR_SPOTIFY_KEY="142b583129b2df829de3656f9eb484e6"
GR_SPOTIFY_CLIENT="9a8d2f0ce77a4e248bb71fefcb557637"
GR_NETFLIX_TOKEN="YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm"
GR_TWITCH_CLIENT="kimne78kx3ncx6brgo4mv6wki5h1ko"
GR_CHATGPT_KEY="client-zUdXdSTygXJdzoE0sWTkP8GKTVsUMF2IRM7ShVO2JAG"
GR_REDDIT_BASIC="b2hYcG9xclpZdWIxa2c6"
GR_DISNEY_KEY="ZGlzbmV5JmFuZHJvaWQmMS4wLjA.bkeb0m230uUhv8qrAXuNu39tbE_mD5EEhM_NAcohjyA"
# shellcheck disable=SC2016  # $registerDevice — переменная GraphQL, не bash
GR_DISNEY_BODY='{"query":"mutation registerDevice($registerDevice: RegisterDeviceInput!) { registerDevice(registerDevice: $registerDevice) { __typename } }","variables":{"registerDevice":{"applicationRuntime":"android","attributes":{"operatingSystem":"Android","operatingSystemVersion":"13"},"deviceFamily":"android","deviceLanguage":"en","deviceProfile":"phone","devicePlatformId":"android"}},"operationName":"registerDevice"}'
GR_YT_SOCS="CAISNQgDEitib3FfaWRlbnRpdHlmcm9udGVuZHVpc2VydmVyXzIwMjUwNzMwLjA1X3AwGgJlbiACGgYIgPC_xAY"
GR_GEOAPIFY_KEY="b8568cb9afc64fad861a69edbddb2658"
GR_IPREGISTRY_KEY="sb69ksjcajfs4c"
GR_APC_AUTH="96dc04b3fb"

# ---------- HTTP ----------
# gr_req ipver [curl-аргументы…] -> тело ответа; при ошибке — маркер статуса
gr_req() {
    local v="$1"; shift
    local out code
    out=$(curl "-$v" -sS -L --max-time 10 --retry 1 -A "$GR_UA" -w $'\n%{http_code}' "$@" 2>/dev/null) || true
    code="${out##*$'\n'}"; out="${out%$'\n'*}"
    case "$code" in
        403) echo "@$GR_DENIED";;
        429) echo "@$GR_RATE";;
        5??) echo "@$GR_ERR";;
        000|"") echo "@";;
        *) printf '%s' "$out";;
    esac
}
# HTTP-код без тела (для AI API проверок)
gr_http_code() {   # ipver url [curl-args...]
    local v="$1" url="$2"; shift 2
    curl "-$v" -sS -o /dev/null --max-time 8 -A "$GR_UA" -w '%{http_code}' "$@" "$url" 2>/dev/null || echo "000"
}
# достать поле из JSON; маркеры статуса пропускаем как есть
gr_json() {   # фильтр
    local body; body=$(cat)
    [[ "$body" == @* ]] && { echo "$body"; return; }
    jq -r "$1 // empty" <<<"$body" 2>/dev/null | head -1
}
gr_grep() {   # регулярка perl с одной группой — печатает первую группу
    local body; body=$(cat)
    [[ "$body" == @* ]] && { echo "$body"; return; }
    perl -ne "if (/$1/) { print \"\$1\\n\"; exit }" <<<"$body" 2>/dev/null
}

# ---------- группы сервисов ----------
GR_PLATFORMS=(google youtube twitch chatgpt netflix spotify reddit disney tiktok apple steam microsoft ookla jetbrains playstation)
GR_AI=(gemini openai_api anthropic_api claude grok_api deepseek_api qwen_api mistral_api)
GR_AVAIL=(youtube_premium google_captcha spotify_signup disney_access reddit_guest)
GR_SERVICES=("${GR_PLATFORMS[@]}" "${GR_AI[@]}" "${GR_AVAIL[@]}")

declare -A GR_SERVICE_TITLE=(
    [google]="Google" [youtube]="YouTube" [twitch]="Twitch" [chatgpt]="ChatGPT"
    [netflix]="Netflix" [spotify]="Spotify" [reddit]="Reddit" [disney]="Disney+"
    [tiktok]="TikTok" [apple]="Apple" [steam]="Steam" [microsoft]="Microsoft"
    [ookla]="Ookla" [jetbrains]="JetBrains" [playstation]="PlayStation"
    [gemini]="Gemini" [openai_api]="OpenAI API" [anthropic_api]="Anthropic API"
    [claude]="Claude Web" [grok_api]="Grok API" [deepseek_api]="DeepSeek API"
    [qwen_api]="Qwen API" [mistral_api]="Mistral API"
    [youtube_premium]="YouTube Premium" [google_captcha]="Google без капчи"
    [spotify_signup]="Spotify Signup" [disney_access]="Disney+"
    [reddit_guest]="Reddit Guest"
)

gr_country_name() {
    case "$1" in
        AE) echo "United Arab Emirates";; AM) echo "Armenia";; AT) echo "Austria";; AU) echo "Australia";;
        AZ) echo "Azerbaijan";; BE) echo "Belgium";; BG) echo "Bulgaria";; BR) echo "Brazil";;
        BY) echo "Belarus";; CA) echo "Canada";; CH) echo "Switzerland";; CN) echo "China";;
        CY) echo "Cyprus";; CZ) echo "Czechia";; DE) echo "Germany";; DK) echo "Denmark";;
        EE) echo "Estonia";; ES) echo "Spain";; FI) echo "Finland";; FR) echo "France";;
        GB) echo "United Kingdom";; GE) echo "Georgia";; GR) echo "Greece";; HK) echo "Hong Kong";;
        HR) echo "Croatia";; HU) echo "Hungary";; ID) echo "Indonesia";; IE) echo "Ireland";;
        IL) echo "Israel";; IN) echo "India";; IT) echo "Italy";; JP) echo "Japan";;
        KR) echo "South Korea";; KZ) echo "Kazakhstan";; LT) echo "Lithuania";; LU) echo "Luxembourg";;
        LV) echo "Latvia";; MD) echo "Moldova";; MY) echo "Malaysia";; NL) echo "Netherlands";;
        NO) echo "Norway";; PL) echo "Poland";; PT) echo "Portugal";; RO) echo "Romania";;
        RS) echo "Serbia";; RU) echo "Russia";; SE) echo "Sweden";; SG) echo "Singapore";;
        SK) echo "Slovakia";; TH) echo "Thailand";; TR) echo "Turkey";; TW) echo "Taiwan";;
        UA) echo "Ukraine";; US) echo "United States";; UZ) echo "Uzbekistan";; VN) echo "Vietnam";;
        *) echo "$1";;
    esac
}

gr_yes_no() { [[ "$1" == @* ]] && { echo "$1"; return; }; [[ "$1" == yes ]] && echo "Да" || echo "Нет"; }

gr_ai_probe() {   # ipver url [extra-curl-args]
    local v="$1" url="$2"; shift 2
    local out code
    out=$(curl "-$v" -sS --max-time 8 -A "$GR_UA" -w $'\n%{http_code}' "$@" "$url" 2>/dev/null) || true
    code="${out##*$'\n'}"; out="${out%$'\n'*}"
    case "$code" in
        200|201|204|301|302|400|401|405|422) echo "Да";;
        403)
            if grep -qiE 'unsupported_country|country.*not.*supported|region|not available in your' <<<"$out"; then echo "Нет"
            else echo "@$GR_DENIED"; fi;;
        429) echo "Да";;
        000|"") echo "@";;
        *) echo "@$GR_ERR";;
    esac
}

gr_svc() {   # сервис ipver
    local s="$1" v="$2" r t
    case "$s" in
        google) gr_req "$v" "https://accounts.google.com/v3/signin/identifier?flowName=GlifSetupAndroid" | gr_grep 'name="region" value="([^"]*)"';;
        youtube) r=$(gr_req "$v" "https://www.youtube.com/sw.js_data"); [[ "$r" == @* ]] && echo "$r" || tail -n +3 <<<"$r" | gr_json '.[0][2][0][0][1]';;
        twitch) gr_req "$v" -X POST "https://gql.twitch.tv/gql" -H "Client-Id: $GR_TWITCH_CLIENT" -H 'Content-Type: application/json' \
                    --data '[{"operationName":"VerifyEmail_CurrentUser","variables":{},"extensions":{"persistedQuery":{"version":1,"sha256Hash":"f9e7dcdf7e99c314c82d8f7f725fab5f99d1df3d7359b53c9ae122deec590198"}}}]' \
                    | gr_json '.[0].data.requestInfo.countryCode';;
        chatgpt) gr_req "$v" -X POST "https://ab.chatgpt.com/v1/initialize" -H "Statsig-Api-Key: $GR_CHATGPT_KEY" | gr_json '.derived_fields.country';;
        netflix) gr_req "$v" "https://api.fast.com/netflix/speedtest/v2?https=true&token=$GR_NETFLIX_TOKEN&urlCount=1" | gr_json '.client.location.country';;
        spotify) gr_req "$v" "https://spclient.wg.spotify.com/signup/public/v1/account/?validate=1&key=$GR_SPOTIFY_KEY" -H "X-Client-Id: $GR_SPOTIFY_CLIENT" | gr_json '.country';;
        spotify_signup)
            r=$(gr_req "$v" "https://spclient.wg.spotify.com/signup/public/v1/account/?validate=1&key=$GR_SPOTIFY_KEY" -H "X-Client-Id: $GR_SPOTIFY_CLIENT")
            [[ "$r" == @* ]] && { echo "$r"; return; }
            t=$(jq -r '"\(.status)|\(.is_country_launched)"' <<<"$r" 2>/dev/null)
            [[ -z "$t" ]] && { echo "@"; return; }
            [[ "$t" =~ ^(120|320)\| || "$t" == *"|false" ]] && echo "Нет" || echo "Да";;
        reddit)
            local tok ua="Reddit/Version 2025.29.0/Build 2529021/Android 13"
            tok=$(gr_req "$v" -X POST "https://www.reddit.com/auth/v2/oauth/access-token/loid" -A "$ua" \
                -H "Authorization: Basic $GR_REDDIT_BASIC" -H 'Content-Type: application/json' --data '{"scopes":["email"]}' | gr_json '.access_token')
            [[ -z "$tok" || "$tok" == @* ]] && { echo "${tok:-@}"; return; }
            gr_req "$v" -X POST "https://gql-fed.reddit.com" -A "$ua" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' \
                --data '{"operationName":"UserLocation","variables":{},"extensions":{"persistedQuery":{"version":1,"sha256Hash":"f07de258c54537e24d7856080f662c1b1268210251e5789c8c08f20d76cc8ab2"}}}' \
                | gr_json '.data.userLocation.countryCode';;
        reddit_guest) r=$(gr_req "$v" "https://www.reddit.com"); [[ "$r" == "@$GR_DENIED" ]] && echo "@$GR_DENIED" || { [[ "$r" == @ ]] && echo "@" || echo "Да"; };;
        disney) gr_req "$v" -X POST "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql" -H "Authorization: Bearer $GR_DISNEY_KEY" \
                    -H 'Content-Type: application/json' --data "$GR_DISNEY_BODY" | gr_json '.extensions.sdk.session.location.countryCode';;
        disney_access)
            r=$(gr_req "$v" -X POST "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql" -H "Authorization: Bearer $GR_DISNEY_KEY" \
                -H 'Content-Type: application/json' --data "$GR_DISNEY_BODY")
            [[ "$r" == @* ]] && { echo "$r"; return; }
            [[ "$(jq -r '((.errors // []) | length == 0) and (.extensions.sdk.session.inSupportedLocation == true)' <<<"$r" 2>/dev/null)" == true ]] && echo "Да" || echo "Нет";;
        gemini)
            local cc; cc=$(gr_svc google "$v")
            [[ -z "$cc" || "$cc" == @* ]] && { echo "${cc:-@}"; return; }
            gr_gemini_supported "$cc";;
        openai_api)    gr_ai_probe "$v" "https://api.openai.com/v1/models";;
        anthropic_api) gr_ai_probe "$v" "https://api.anthropic.com/v1/messages" -X POST -H 'Content-Type: application/json' --data '{}';;
        claude)        gr_ai_probe "$v" "https://claude.ai/login";;
        grok_api)      gr_ai_probe "$v" "https://api.x.ai/v1/models";;
        deepseek_api)  gr_ai_probe "$v" "https://api.deepseek.com/v1/models";;
        qwen_api)      gr_ai_probe "$v" "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models";;
        mistral_api)   gr_ai_probe "$v" "https://api.mistral.ai/v1/models";;
        youtube_premium)
            r=$(gr_req "$v" "https://www.youtube.com/premium" -H "Cookie: SOCS=$GR_YT_SOCS" -H 'Accept-Language: en-US,en;q=0.9')
            [[ "$r" == @* ]] && { echo "$r"; return; }
            grep -qi 'youtube premium is not available in your country' <<<"$r" && echo "Нет" || echo "Да";;
        google_captcha)
            r=$(gr_req "$v" "https://www.google.com/search?q=cats" -H 'Accept-Language: en-US,en;q=0.9')
            [[ "$r" == @* ]] && { echo "$r"; return; }
            grep -qiE 'unusual traffic from|is blocked|unaddressed abuse' <<<"$r" && echo "Капча" || echo "Нет";;
        apple) r=$(gr_req "$v" "https://gspe1-ssl.ls.apple.com/pep/gcc"); [[ "$r" =~ ^[A-Z]{2}$ || "$r" == @* ]] && echo "$r";;
        steam) curl "-$v" -sS -I --max-time 10 -A "$GR_UA" "https://store.steampowered.com" 2>/dev/null | gr_grep 'steamCountry=([^%;]*)';;
        tiktok) gr_req "$v" "https://www.tiktok.com/api/v1/web-cookie-privacy/config?appId=1988" | gr_json '.body.appProps.region';;
        ookla) gr_req "$v" "https://www.speedtest.net/api/js/config-sdk" | gr_json '.location.countryCode';;
        jetbrains) gr_req "$v" "https://data.services.jetbrains.com/geo" | gr_json '.code';;
        playstation) curl "-$v" -sS -I --max-time 10 -A "$GR_UA" "https://www.playstation.com" 2>/dev/null | gr_grep 'country=([^;\s]*)';;
        microsoft) gr_req "$v" "https://login.live.com" | gr_grep '"sRequestCountry":"([^"]*)"';;
    esac
}

# Gemini: есть ли страна в официальном списке регионов Google AI
gr_gemini_supported() {   # cc
    local cc="$1" md names n
    md=$(curl -sS --max-time 10 "https://ai.google.dev/gemini-api/docs/available-regions.md.txt" 2>/dev/null)
    [[ -z "$md" ]] && { echo "@"; return; }
    names=$(curl -sS --max-time 10 "https://cdn.jsdelivr.net/npm/cldr-localenames-full/main/en/territories.json" 2>/dev/null \
        | jq -r --arg c "$cc" '.main.en.localeDisplayNames.territories | to_entries[] | select(.key | startswith($c)) | .value' 2>/dev/null)
    [[ -z "$names" ]] && { echo "@"; return; }
    while IFS= read -r n; do
        grep -qiF -- "- $n" <<<"$md" && { echo "Да"; return; }
    done <<<"$names"
    echo "Нет"
}

# ---------- CDN ----------
GR_CDN=(cloudflare youtube netflix)
declare -A GR_CDN_TITLE=([cloudflare]="Cloudflare" [youtube]="YouTube" [netflix]="Netflix")

gr_iata_country() {   # IATA -> ISO страны (кэш на время отчёта)
    local iata="$1" f="$GR_TMP/iata_$1"
    [[ -s "$f" ]] && { cat "$f"; return; }
    curl -sS --max-time 10 -X POST "https://www.air-port-codes.com/api/v1/single" -H "APC-Auth: $GR_APC_AUTH" \
        -H 'Referer: https://www.air-port-codes.com/' --data "iata=$iata" 2>/dev/null | jq -r '.airport.country.iso // empty' | tee "$f"
}

gr_cdn() {   # cdn ipver -> "CC (node)"
    local c="$1" v="$2" r iata cc node
    case "$c" in
        cloudflare)
            r=$(gr_req "$v" "https://speed.cloudflare.com/meta" -H 'Referer: https://speed.cloudflare.com')
            [[ "$r" == @* ]] && { echo "$r"; return; }
            iata=$(jq -r '.colo.iata // .colo // empty' <<<"$r" 2>/dev/null); cc=$(jq -r '.colo.cca2 // empty' <<<"$r" 2>/dev/null)
            [[ -n "$iata" ]] && echo "${cc:-?} ($iata)";;
        youtube)
            r=$(gr_req "$v" "https://redirector.googlevideo.com/report_mapping?di=no")
            [[ "$r" == @* ]] && { echo "$r"; return; }
            node=$(awk '{print $3}' <<<"$r")
            iata=$(cut -f2 -d'-' <<<"$node" | cut -c1-3 | tr '[:lower:]' '[:upper:]')
            [[ "$iata" =~ ^[A-Z]{3}$ ]] && echo "$(gr_iata_country "$iata") (${node:-$iata})";;
        netflix)
            r=$(gr_req "$v" "https://api.fast.com/netflix/speedtest/v2?https=true&token=$GR_NETFLIX_TOKEN&urlCount=1")
            [[ "$r" == @* ]] && { echo "$r"; return; }
            cc=$(jq -r '.targets[0].location.country // empty' <<<"$r" 2>/dev/null)
            node=$(jq -r '.targets[0].url // empty' <<<"$r" 2>/dev/null | sed -E 's#^https?://([^./]+).*#\1#')
            [[ -n "$cc" ]] && echo "${cc}${node:+ ($node)}";;
    esac
}

# ---------- гео-базы ----------
GR_GEOIP=(maxmind ripe ipinfo cloudflare ipregistry ipapi_co ifconfig ip2location iplocation country_is geoapify geojs ipapi_is ipbase ipquery ipwho ip_api)
declare -A GR_GEOIP_TITLE=([maxmind]="MaxMind" [ripe]="RIPE" [ipinfo]="ipinfo.io" [cloudflare]="Cloudflare"
    [ipregistry]="ipregistry.co" [ipapi_co]="ipapi.co" [ifconfig]="ifconfig.co" [ip2location]="ip2location.io" [iplocation]="iplocation.com"
    [country_is]="country.is" [geoapify]="geoapify.com" [geojs]="geojs.io" [ipapi_is]="ipapi.is" [ipbase]="ipbase.com"
    [ipquery]="ipquery.io" [ipwho]="ipwho.is" [ip_api]="ip-api.com")

gr_geoip() {   # база ipver ip
    local g="$1" v="$2" ip="$3"
    case "$g" in
        maxmind) gr_req "$v" "https://geoip.maxmind.com/geoip/v2.1/city/me" -H 'Referer: https://www.maxmind.com' | gr_json '.country.iso_code';;
        ripe) gr_req "$v" "https://rdap.db.ripe.net/ip/$ip" | gr_json '.country';;
        ipinfo) gr_req "$v" "https://ipinfo.io/widget/demo/$ip" | gr_json '.data.country';;
        cloudflare) gr_req "$v" "https://speed.cloudflare.com/meta" -H 'Referer: https://speed.cloudflare.com' | gr_json '.country';;
        ipregistry) gr_req "$v" "https://api.ipregistry.co/$ip?hostname=true&key=$GR_IPREGISTRY_KEY" -H 'Origin: https://ipregistry.co' | gr_json '.location.country.code';;
        ipapi_co) gr_req "$v" "https://ipapi.co/$ip/json" | gr_json '.country';;
        ifconfig) local r; r=$(gr_req "$v" "https://ifconfig.co/country-iso?ip=$ip"); r="${r//[$'\r\n ']/}"; [[ "$r" =~ ^[A-Z]{2}$ || "$r" == @* ]] && echo "$r";;
        ip2location) gr_req "$v" "https://api.ip2location.io/?ip=$ip" | gr_json '.country_code';;
        iplocation) gr_req "$v" -X POST "https://iplocation.com" --data "ip=$ip" | gr_json '.country_code';;
        country_is) gr_req "$v" "https://api.country.is/$ip" | gr_json '.country';;
        geoapify) gr_req "$v" "https://api.geoapify.com/v1/ipinfo?&ip=$ip&apiKey=$GR_GEOAPIFY_KEY" | gr_json '.country.iso_code';;
        geojs) gr_req "$v" "https://get.geojs.io/v1/ip/country.json?ip=$ip" | gr_json '.[0].country // .country';;
        ipapi_is) gr_req "$v" "https://api.ipapi.is/?q=$ip" | gr_json '.location.country_code';;
        ipbase) gr_req "$v" "https://api.ipbase.com/v2/info?ip=$ip" | gr_json '.data.location.country.alpha2';;
        ipquery) gr_req "$v" "https://api.ipquery.io/$ip" | gr_json '.location.country_code';;
        ipwho) gr_req "$v" "https://ipwho.is/$ip" | gr_json '.country_code';;
        ip_api) gr_req "$v" "http://ip-api.com/json/$ip?fields=countryCode" | gr_json '.countryCode';;
    esac
}

# ---------- утилиты форматирования карточек ----------
gr_pad() { local t="$1" w="$2"; printf '%s%*s' "$t" $(( w > ${#t} ? w - ${#t} : 0 )) ""; }
_gr_rep() { local c="$1" n="$2" s=""; (( n > 0 )) && printf -v s '%*s' "$n" "" && printf '%s' "${s// /$c}"; }

_gr_vis_len() {
    local s
    s=$(printf '%s' "$1" | sed $'s/\033\\[[0-9;]*m//g')
    echo "${#s}"
}

_gr_bar() {   # filled total width
    local filled="${1:-0}" total="${2:-1}" w="${3:-30}" fill=0 rest
    (( total > 0 )) && fill=$(( filled * w / total ))
    (( fill > w )) && fill=$w
    (( fill < 0 )) && fill=0
    rest=$(( w - fill ))
    printf '%s%s%s%s%s' "$C_CYAN" "$(_gr_rep '━' "$fill")" "$C_GRAY" "$(_gr_rep '━' "$rest")" "$C_RESET"
}

_gr_badge() {   # CC
    if [[ -n "$C_CYAN" ]]; then
        printf '\033[1;30;46m %s \033[0m' "$1"
    else
        printf '[%s]' "$1"
    fi
}

_gr_box_top() {   # title inner_w title_color [extra_text]
    local ttl="$1" iw="$2" tcol="${3:-$C_CYAN}" extra="${4:-}"
    local ex_vis=0
    [[ -n "$extra" ]] && ex_vis=$(( $(_gr_vis_len "$extra") + 1 ))
    local head_vis=$(( ${#ttl} + ex_vis ))
    local dash=$(( iw - head_vis - 3 ))
    (( dash < 1 )) && dash=1
    printf '%s╭─%s %s%s%s%s %s%s╮%s' "$C_GRAY" "$C_RESET" "$tcol" "$ttl" "$C_RESET" "${extra:+ $extra}" "$C_GRAY" "$(_gr_rep '─' "$dash")" "$C_RESET"
}

_gr_box_line() {   # formatted_content inner_w
    local content="$1" iw="$2" vlen pad
    vlen=$(_gr_vis_len "$content")
    pad=$(( iw - vlen - 2 ))
    (( pad < 0 )) && pad=0
    printf '%s│%s %s%*s %s│%s' "$C_GRAY" "$C_RESET" "$content" "$pad" "" "$C_GRAY" "$C_RESET"
}

_gr_box_bot() {   # inner_w
    printf '%s╰%s╯%s' "$C_GRAY" "$(_gr_rep '─' "$1")" "$C_RESET"
}

# Отформатировать одно значение: для платформ — код страны, для AI/Доступности — ✓/✗/⊘/?
_gr_fmt_val() {   # raw width ref mode(geo|bool|inv)
    local raw="$1" w="$2" ref="${3:-}" mode="${4:-geo}" txt col="$C_BOLD"
    [[ -z "$raw" || "$raw" == "@" ]] && raw="$GR_NA"
    raw="${raw#@}"
    if [[ "$mode" == bool || "$mode" == inv ]]; then
        case "$raw" in
            Да)  if [[ "$mode" == inv ]]; then txt="✗"; col="$C_RED"; else txt="✓"; col="$C_GREEN"; fi;;
            Нет) if [[ "$mode" == inv ]]; then txt="✓"; col="$C_GREEN"; else txt="✗"; col="$C_RED"; fi;;
            Капча) txt="✗"; col="$C_RED";;
            "$GR_DENIED") txt="⊘"; col="$C_RED";;
            "$GR_NA"|"$GR_ERR"|"$GR_RATE") txt="?"; col="$C_GRAY";;
            *) txt="$raw"; col="$C_GRAY";;
        esac
    else
        case "$raw" in
            "$GR_NA") txt="?"; col="$C_GRAY";;
            "$GR_DENIED") txt="⊘"; col="$C_RED";;
            "$GR_ERR"|"$GR_RATE") txt="?"; col="$C_YELLOW";;
            *)
                txt="${raw:0:2}"
                if [[ -n "$ref" && "$txt" =~ ^[A-Z]{2}$ && "$txt" != "$ref" ]]; then col="$C_YELLOW"
                else col="$C_WHITE"; fi;;
        esac
    fi
    printf '%s%s%s' "$col" "$(gr_pad "$txt" "$w")" "$C_RESET"
}

# эталонная страна версии IP: та, что у большинства гео-баз (нет ответов — у
# большинства сервисов). RIPE (rdap) — реестр, не геолокация.
GR_REGISTRY=ripe
gr_ref() {   # ipver -> "страна совпавших всего"
    local v="$1" pre out
    for pre in geo svc; do
        out=$(for f in "$GR_TMP/${pre}_"*"_$v"; do [[ -f "$f" && "$f" != */geo_${GR_REGISTRY}_* ]] && head -1 "$f"; done | grep -E '^[A-Z]{2}$' \
            | sort | uniq -c | sort -k1,1nr -k2,2 | awk '{n += $1; if (NR == 1) { c = $2; m = $1 } } END { if (n) print c, m, n }')
        [[ -n "$out" ]] && { echo "$out"; return; }
    done
}

gr_mask() {   # 78.135.77.114 -> 78.135.*.*, 2a01:f900:11:5::1 -> 2a01:f900:11::
    local ip="$1" p
    if [[ "$ip" == *:* ]]; then IFS=: read -ra p <<<"$ip"; echo "${p[0]}:${p[1]}:${p[2]}::"
    else echo "${ip%.*.*}.*.*"; fi
}

geocheck_run() {
    local rc=0
    GR_TMP=$(mktemp -d)
    _geocheck_run "$@" || rc=$?
    rm -rf "$GR_TMP"; GR_TMP=""
    return "$rc"
}

_geocheck_run() {
    have jq || die "Нужен jq"
    local show_full=no; [[ "${1:-}" == --full ]] && show_full=yes
    local ip4 ip6 vers=()
    ip4=$(curl -4 -sS --max-time 6 https://api.ipify.org 2>/dev/null)
    ip6=$(curl -6 -sS --max-time 6 https://api6.ipify.org 2>/dev/null)
    is_ipv4 "$ip4" && vers+=(4) || ip4=""
    [[ "$ip6" == *:* ]] && vers+=(6) || ip6=""
    ((${#vers[@]})) || die "Нет доступа в интернет"

    # всё параллельно, результат — файлы <тип>_<имя>_<версия>
    local v s ipv
    for v in "${vers[@]}"; do
        [[ $v == 4 ]] && ipv="$ip4" || ipv="$ip6"
        for s in "${GR_SERVICES[@]}"; do ( gr_svc "$s" "$v" > "$GR_TMP/svc_${s}_$v" ) & done
        for s in "${GR_CDN[@]}"; do ( gr_cdn "$s" "$v" > "$GR_TMP/cdn_${s}_$v" ) & done
        for s in "${GR_GEOIP[@]}"; do ( gr_geoip "$s" "$v" "$ipv" > "$GR_TMP/geo_${s}_$v" ) & done
    done
    ( curl -sS --max-time 10 "https://ipinfo.io/widget/demo/${ip4:-$ip6}" > "$GR_TMP/asn" 2>/dev/null ) &
    ( curl -sS --max-time 10 "https://rdap.db.ripe.net/ip/${ip4:-$ip6}" > "$GR_TMP/rdap4" 2>/dev/null ) &
    [[ -n "$ip6" ]] && ( curl -sS --max-time 10 "https://rdap.db.ripe.net/ip/$ip6" > "$GR_TMP/rdap6" 2>/dev/null ) &
    local spin='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' i=0
    while [[ -n "$(jobs -rp)" ]]; do
        [[ -t 1 ]] && printf '\r  %s%s%s Спрашиваю сервисы, AI, CDN и гео-базы…' "$C_CYAN" "${spin:i++%10:1}" "$C_RESET"
        sleep 0.15
    done
    [[ -t 1 ]] && printf '\r\033[K'

    # метаданные и эталонная страна
    local reg4 reg6 asn
    reg4=$(jq -r '.country // empty' "$GR_TMP/rdap4" 2>/dev/null)
    reg6=$(jq -r '.country // empty' "$GR_TMP/rdap6" 2>/dev/null)
    asn=$(jq -r '.data.org // empty' "$GR_TMP/asn" 2>/dev/null)
    local s4="$ip4" s6="$ip6"
    [[ "$show_full" == no ]] && { [[ -n "$ip4" ]] && s4=$(gr_mask "$ip4"); [[ -n "$ip6" ]] && s6=$(gr_mask "$ip6"); }
    local has6=0; [[ -n "$ip6" ]] && has6=1

    local ref4="" ref6="" r4 r6 m4=0 n4=0 m6=0 n6=0
    r4=$(gr_ref 4); r6=$(gr_ref 6)
    [[ -n "$r4" ]] && read -r ref4 m4 n4 <<<"$r4"
    [[ -n "$r6" ]] && read -r ref6 m6 n6 <<<"$r6"
    local main_ref="${ref4:-$ref6}"
    local main_reg="${reg4:-$reg6}"

    # подсчёт общих проверок (пройдено / всего) и сбор расхождений для блока «Внимание»
    local total_chk=0 ok_chk=0
    local -a att_lines=()
    local val4 val6
    for s in "${GR_PLATFORMS[@]}"; do
        val4=""; [[ -f "$GR_TMP/svc_${s}_4" ]] && val4=$(head -1 "$GR_TMP/svc_${s}_4")
        val6=""; [[ -f "$GR_TMP/svc_${s}_6" ]] && val6=$(head -1 "$GR_TMP/svc_${s}_6")
        if [[ -n "$ip4" ]]; then
            total_chk=$((total_chk + 1))
            if [[ "$val4" =~ ^[A-Z]{2}$ && "$val4" == "$ref4" ]]; then ok_chk=$((ok_chk + 1))
            elif [[ "$val4" =~ ^[A-Z]{2}$ && -n "$ref4" && "$val4" != "$ref4" ]]; then
                att_lines+=("${GR_SERVICE_TITLE[$s]}"$'\037'"$val4"$'\037'"$val6"$'\037'"другая страна")
            elif [[ "$val4" == "@$GR_DENIED" ]]; then
                att_lines+=("${GR_SERVICE_TITLE[$s]}"$'\037'"$val4"$'\037'"$val6"$'\037'"IP заблокирован")
            fi
        fi
    done
    for s in "${GR_AI[@]}"; do
        val4=""; [[ -f "$GR_TMP/svc_${s}_4" ]] && val4=$(head -1 "$GR_TMP/svc_${s}_4")
        val6=""; [[ -f "$GR_TMP/svc_${s}_6" ]] && val6=$(head -1 "$GR_TMP/svc_${s}_6")
        if [[ -n "$ip4" ]]; then
            total_chk=$((total_chk + 1))
            if [[ "$val4" == Да ]]; then ok_chk=$((ok_chk + 1))
            elif [[ "$val4" == Нет ]]; then att_lines+=("${GR_SERVICE_TITLE[$s]}"$'\037'"✗"$'\037'"$val6"$'\037'"регион закрыт")
            elif [[ "$val4" == "@$GR_DENIED" ]]; then att_lines+=("${GR_SERVICE_TITLE[$s]}"$'\037'"⊘"$'\037'"$val6"$'\037'"IP заблокирован")
            fi
        fi
    done
    for s in "${GR_AVAIL[@]}"; do
        val4=""; [[ -f "$GR_TMP/svc_${s}_4" ]] && val4=$(head -1 "$GR_TMP/svc_${s}_4")
        val6=""; [[ -f "$GR_TMP/svc_${s}_6" ]] && val6=$(head -1 "$GR_TMP/svc_${s}_6")
        if [[ -n "$ip4" ]]; then
            total_chk=$((total_chk + 1))
            if [[ "$s" == google_captcha ]]; then
                if [[ "$val4" == Нет ]]; then ok_chk=$((ok_chk + 1))
                elif [[ "$val4" == Капча ]]; then att_lines+=("${GR_SERVICE_TITLE[$s]}"$'\037'"✗"$'\037'"$val6"$'\037'"капча Google"); fi
            else
                if [[ "$val4" == Да ]]; then ok_chk=$((ok_chk + 1))
                elif [[ "$val4" == Нет ]]; then att_lines+=("${GR_SERVICE_TITLE[$s]}"$'\037'"✗"$'\037'"$val6"$'\037'"недоступно")
                elif [[ "$val4" == "@$GR_DENIED" ]]; then att_lines+=("${GR_SERVICE_TITLE[$s]}"$'\037'"⊘"$'\037'"$val6"$'\037'"IP заблокирован"); fi
            fi
        fi
    done
    # гео-базы (кроме реестра RIPE) тоже считаем в общий прогресс
    local -a geo_odd=()
    for s in "${GR_GEOIP[@]}"; do
        val4=""; [[ -f "$GR_TMP/geo_${s}_4" ]] && val4=$(head -1 "$GR_TMP/geo_${s}_4")
        [[ "$s" == "$GR_REGISTRY" ]] && continue
        if [[ -n "$ip4" && "$val4" =~ ^[A-Z]{2}$ ]]; then
            total_chk=$((total_chk + 1))
            if [[ "$val4" == "$ref4" ]]; then ok_chk=$((ok_chk + 1))
            else geo_odd+=("${val4}"$'\t'"${GR_GEOIP_TITLE[$s]}"); fi
        fi
    done

    # ---------- 1. ШАПКА ----------
    local bar_char="${C_CYAN}┃${C_RESET}"
    echo
    printf ' %s %sfail2detect GeoCheck%s %s· v%s%s\n' "$bar_char" "$C_BOLD$C_WHITE" "$C_RESET" "$C_GRAY" "$F2D_VERSION" "$C_RESET"
    printf ' %s\n' "$bar_char"
    if [[ -n "$ip4" ]]; then
        printf ' %s %sIPv4%s  %s%-16s%s %s%s%s' "$bar_char" "$C_GRAY" "$C_RESET" "$C_BOLD$C_WHITE" "$s4" "$C_RESET" "$C_WHITE" "${asn:-—}" "$C_RESET"
        [[ -n "$reg4" ]] && printf '  %sреестр: %s%s' "$C_GRAY" "$reg4" "$C_RESET"
        echo
    fi
    if [[ -n "$ip6" ]]; then
        printf ' %s %sIPv6%s  %s%-16s%s' "$bar_char" "$C_GRAY" "$C_RESET" "$C_BOLD$C_WHITE" "$s6" "$C_RESET"
        [[ -n "$reg6" ]] && printf '  %sреестр: %s%s' "$C_GRAY" "$reg6" "$C_RESET"
        echo
    fi
    if [[ -n "$main_ref" ]]; then
        printf ' %s\n' "$bar_char"
        printf ' %s %s  %s%s%s   %sвидят большинство сервисов' "$bar_char" "$(_gr_badge "$main_ref")" "$C_BOLD$C_WHITE" "$(gr_country_name "$main_ref")" "$C_RESET" "$C_GRAY"
        [[ -n "$ref4" && -n "$ref6" && "$ref6" != "$ref4" ]] && printf ' (IPv6: %s)' "$ref6"
        printf '%s\n' "$C_RESET"
        printf ' %s %s  %s%d/%d проверок пройдено%s\n' "$bar_char" "$(_gr_bar "$ok_chk" "$total_chk" 38)" "$C_GRAY" "$ok_chk" "$total_chk" "$C_RESET"
    fi

    # ширина полной карточки (74 символа, или 82 если есть IPv6)
    local full_w=74; (( has6 )) && full_w=82

    # ---------- 2. КАРТОЧКА «ВНИМАНИЕ» ----------
    if ((${#att_lines[@]})); then
        echo
        printf ' %s\n' "$(_gr_box_top "Внимание" "$full_w" "$C_YELLOW")"
        if (( has6 )); then
            printf ' %s\n' "$(_gr_box_line "$(printf '%s%s%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" 22)" "$(gr_pad "IPv4" 8)" "$(gr_pad "IPv6" 8)" "Причина" "$C_RESET")" "$full_w")"
        else
            printf ' %s\n' "$(_gr_box_line "$(printf '%s%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" 22)" "$(gr_pad "IPv4" 10)" "Причина" "$C_RESET")" "$full_w")"
        fi
        local row rn rv4 rv6 rwhy c4 c6
        for row in "${att_lines[@]}"; do
            IFS=$'\037' read -r rn rv4 rv6 rwhy <<<"$row"
            if [[ "$rv4" == "✗" || "$rv4" == "⊘" ]]; then
                c4="${C_RED}$(gr_pad "$rv4" $(( has6 ? 8 : 10 )))${C_RESET}"
            else
                c4="$(_gr_fmt_val "$rv4" $(( has6 ? 8 : 10 )) "$ref4" geo)"
            fi
            if (( has6 )); then
                c6="$(_gr_fmt_val "$rv6" 8 "$ref6" geo)"
                printf ' %s\n' "$(_gr_box_line "$(printf '%s%s%s%s%s%s%s' "$C_WHITE" "$(gr_pad "$rn" 22)" "$C_RESET" "$c4" "$c6" "$C_GRAY" "$rwhy$C_RESET")" "$full_w")"
            else
                printf ' %s\n' "$(_gr_box_line "$(printf '%s%s%s%s%s%s' "$C_WHITE" "$(gr_pad "$rn" 22)" "$C_RESET" "$c4" "$C_GRAY" "$rwhy$C_RESET")" "$full_w")"
            fi
        done
        printf ' %s\n' "$(_gr_box_bot "$full_w")"
    fi

    # ---------- 3. КАРТОЧКИ «ПЛАТФОРМЫ» И «AI-СЕРВИСЫ» (РЯДОМ) ----------
    local left_w=$(( (full_w - 3) / 2 )) right_w=$(( full_w - 3 - (full_w - 3) / 2 ))
    local -a left_rows=() right_rows=()
    local lw1=$(( has6 ? 17 : 20 )) rw1=$(( has6 ? 17 : 20 ))

    if (( has6 )); then
        left_rows+=("$(printf '%s%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" "$lw1")" "$(gr_pad "IPv4" 6)" "IPv6" "$C_RESET")")
        right_rows+=("$(printf '%s%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" "$rw1")" "$(gr_pad "IPv4" 6)" "IPv6" "$C_RESET")")
    else
        left_rows+=("$(printf '%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" "$lw1")" "IPv4" "$C_RESET")")
        right_rows+=("$(printf '%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" "$rw1")" "IPv4" "$C_RESET")")
    fi

    for s in "${GR_PLATFORMS[@]}"; do
        val4=""; [[ -f "$GR_TMP/svc_${s}_4" ]] && val4=$(head -1 "$GR_TMP/svc_${s}_4")
        val6=""; [[ -f "$GR_TMP/svc_${s}_6" ]] && val6=$(head -1 "$GR_TMP/svc_${s}_6")
        if (( has6 )); then
            left_rows+=("$(printf '%s%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s]}" "$lw1")" "$C_RESET" "$(_gr_fmt_val "$val4" 6 "$ref4" geo)" "$(_gr_fmt_val "$val6" 4 "$ref6" geo)")")
        else
            left_rows+=("$(printf '%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s]}" "$lw1")" "$C_RESET" "$(_gr_fmt_val "$val4" 6 "$ref4" geo)")")
        fi
    done

    for s in "${GR_AI[@]}"; do
        val4=""; [[ -f "$GR_TMP/svc_${s}_4" ]] && val4=$(head -1 "$GR_TMP/svc_${s}_4")
        val6=""; [[ -f "$GR_TMP/svc_${s}_6" ]] && val6=$(head -1 "$GR_TMP/svc_${s}_6")
        if (( has6 )); then
            right_rows+=("$(printf '%s%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s]}" "$rw1")" "$C_RESET" "$(_gr_fmt_val "$val4" 6 "" bool)" "$(_gr_fmt_val "$val6" 4 "" bool)")")
        else
            right_rows+=("$(printf '%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s]}" "$rw1")" "$C_RESET" "$(_gr_fmt_val "$val4" 6 "" bool)")")
        fi
    done

    local max_r=${#left_rows[@]}
    (( ${#right_rows[@]} > max_r )) && max_r=${#right_rows[@]}
    echo
    printf ' %s %s\n' "$(_gr_box_top "Платформы" "$left_w" "$C_CYAN")" "$(_gr_box_top "AI-сервисы" "$right_w" "$C_CYAN")"
    local idx
    for (( idx = 0; idx < max_r; idx++ )); do
        printf ' %s %s\n' "$(_gr_box_line "${left_rows[$idx]:-}" "$left_w")" "$(_gr_box_line "${right_rows[$idx]:-}" "$right_w")"
    done
    printf ' %s %s\n' "$(_gr_box_bot "$left_w")" "$(_gr_box_bot "$right_w")"

    # ---------- 4. КАРТОЧКА «ДОСТУПНОСТЬ» (2 КОЛОНКИ) ----------
    echo
    printf ' %s\n' "$(_gr_box_top "Доступность" "$full_w" "$C_CYAN")"
    local half=$(( (${#GR_AVAIL[@]} + 1) / 2 ))
    local aw1=21 avw=$(( has6 ? 12 : 10 ))
    if (( has6 )); then
        printf ' %s\n' "$(_gr_box_line "$(printf '%s%s%s%s%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" "$aw1")" "$(gr_pad "IPv4" 6)" "$(gr_pad "IPv6" 8)" "$(gr_pad "Сервис" "$aw1")" "$(gr_pad "IPv4" 6)" "IPv6" "$C_RESET")" "$full_w")"
    else
        printf ' %s\n' "$(_gr_box_line "$(printf '%s%s%s%s%s%s' "$C_GRAY" "$(gr_pad "Сервис" "$aw1")" "$(gr_pad "IPv4" 13)" "$(gr_pad "Сервис" "$aw1")" "IPv4" "$C_RESET")" "$full_w")"
    fi
    for (( idx = 0; idx < half; idx++ )); do
        local s1="${GR_AVAIL[$idx]}" s2="${GR_AVAIL[$((idx + half))]:-}"
        local m1=bool m2=bool; [[ "$s1" == google_captcha ]] && m1=inv; [[ "$s2" == google_captcha ]] && m2=inv
        local a14="" a16="" a24="" a26=""
        [[ -f "$GR_TMP/svc_${s1}_4" ]] && a14=$(head -1 "$GR_TMP/svc_${s1}_4")
        [[ -f "$GR_TMP/svc_${s1}_6" ]] && a16=$(head -1 "$GR_TMP/svc_${s1}_6")
        local col_l col_r=""
        if (( has6 )); then
            col_l="$(printf '%s%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s1]}" "$aw1")" "$C_RESET" "$(_gr_fmt_val "$a14" 6 "" "$m1")" "$(_gr_fmt_val "$a16" 8 "" "$m1")")"
            if [[ -n "$s2" ]]; then
                [[ -f "$GR_TMP/svc_${s2}_4" ]] && a24=$(head -1 "$GR_TMP/svc_${s2}_4")
                [[ -f "$GR_TMP/svc_${s2}_6" ]] && a26=$(head -1 "$GR_TMP/svc_${s2}_6")
                col_r="$(printf '%s%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s2]}" "$aw1")" "$C_RESET" "$(_gr_fmt_val "$a24" 6 "" "$m2")" "$(_gr_fmt_val "$a26" 4 "" "$m2")")"
            fi
        else
            col_l="$(printf '%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s1]}" "$aw1")" "$C_RESET" "$(_gr_fmt_val "$a14" 13 "" "$m1")")"
            if [[ -n "$s2" ]]; then
                [[ -f "$GR_TMP/svc_${s2}_4" ]] && a24=$(head -1 "$GR_TMP/svc_${s2}_4")
                col_r="$(printf '%s%s%s%s' "$C_WHITE" "$(gr_pad "${GR_SERVICE_TITLE[$s2]}" "$aw1")" "$C_RESET" "$(_gr_fmt_val "$a24" 6 "" "$m2")")"
            fi
        fi
        printf ' %s\n' "$(_gr_box_line "${col_l}${col_r}" "$full_w")"
    done
    printf ' %s\n' "$(_gr_box_bot "$full_w")"

    # ---------- 5. КАРТОЧКА «GeoIP» ----------
    local gm=$m4 gn=$n4 gref="$ref4"; [[ -z "$gref" ]] && { gm=$m6; gn=$n6; gref="$ref6"; }
    echo
    printf ' %s\n' "$(_gr_box_top "GeoIP" "$full_w" "$C_CYAN" "$(printf '%s· %s%s %s%d/%d%s' "$C_GRAY" "$C_BOLD$C_WHITE" "${gref:-?}" "$C_GRAY" "$gm" "$gn" "$C_RESET")")"
    printf ' %s\n' "$(_gr_box_line "$(_gr_bar "$gm" "$gn" $(( full_w - 4 )))" "$full_w")"
    if ((${#geo_odd[@]})); then
        local go gcc gname
        for go in "${geo_odd[@]}"; do
            IFS=$'\t' read -r gcc gname <<<"$go"
            printf ' %s\n' "$(_gr_box_line "$(printf '%s%-4s%s %s%s%s' "$C_YELLOW" "$gcc" "$C_RESET" "$C_WHITE" "$gname" "$C_RESET")" "$full_w")"
        done
    fi
    if [[ -n "$main_reg" && -n "$gref" && "$main_reg" != "$gref" ]]; then
        printf ' %s\n' "$(_gr_box_line "$(printf '%s%-4s%s %sRIPE (реестр, не геолокация)%s' "$C_GRAY" "$main_reg" "$C_RESET" "$C_GRAY" "$C_RESET")" "$full_w")"
    fi
    if [[ "$show_full" == yes ]]; then
        local g_ok=""
        for s in "${GR_GEOIP[@]}"; do
            [[ "$s" == "$GR_REGISTRY" ]] && continue
            val4=""; [[ -f "$GR_TMP/geo_${s}_4" ]] && val4=$(head -1 "$GR_TMP/geo_${s}_4")
            [[ "$val4" == "$gref" ]] && g_ok+="${g_ok:+, }${GR_GEOIP_TITLE[$s]}"
        done
        [[ -n "$g_ok" ]] && printf ' %s\n' "$(_gr_box_line "$(printf '%sСовпадают (%s): %s%s' "$C_GRAY" "$gref" "${g_ok:0:$((full_w - 22))}" "$C_RESET")" "$full_w")"
    elif (( ! ${#geo_odd[@]} )); then
        printf ' %s\n' "$(_gr_box_line "$(printf '%s✓ Все ответившие гео-базы видят %s%s' "$C_GREEN" "${gref:-?}" "$C_RESET")" "$full_w")"
    fi
    printf ' %s\n' "$(_gr_box_bot "$full_w")"

    # ---------- 6. БЛОК «CDN» ----------
    echo
    printf ' %s %sCDN%s\n' "$bar_char" "$C_CYAN" "$C_RESET"
    printf ' %s %s%s%s%s%s\n' "$bar_char" "$C_GRAY" "$(gr_pad "Сервис" 18)" "$(gr_pad "IPv4" 10)" "Узел" "$C_RESET"
    for s in "${GR_CDN[@]}"; do
        val4=""; [[ -f "$GR_TMP/cdn_${s}_4" ]] && val4=$(head -1 "$GR_TMP/cdn_${s}_4")
        local ccc="?" cnode="—"
        if [[ "$val4" =~ ^([A-Z]{2})\ \((.+)\)$ ]]; then
            ccc="${BASH_REMATCH[1]}"; cnode="${BASH_REMATCH[2]}"
        elif [[ "$val4" =~ ^[A-Z]{2}$ ]]; then
            ccc="$val4"
        fi
        printf ' %s %s%s%s%s%s%s%s\n' "$bar_char" "$C_WHITE" "$(gr_pad "${GR_CDN_TITLE[$s]}" 18)" "$C_RESET" \
            "$(_gr_fmt_val "$ccc" 10 "$ref4" geo)" "$C_BOLD$C_WHITE" "$cnode" "$C_RESET"
    done

    # ---------- 7. ЛЕГЕНДА ----------
    echo
    printf '  %s✓%s %sдоступен%s · %s✗%s %sрегион закрыт%s · %s⊘%s %sIP заблокирован%s · %s?%s %sнеизвестно%s\n' \
        "$C_GREEN" "$C_RESET" "$C_GRAY" "$C_RESET" \
        "$C_RED" "$C_RESET" "$C_GRAY" "$C_RESET" \
        "$C_RED" "$C_RESET" "$C_GRAY" "$C_RESET" \
        "$C_GRAY" "$C_RESET" "$C_GRAY" "$C_RESET"
}
