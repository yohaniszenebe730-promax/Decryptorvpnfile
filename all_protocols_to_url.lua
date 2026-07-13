local function Base64Encode(str)
    local b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    local result = ""
    local len = #str
    local i = 1
    while i <= len do
        local c1 = string.byte(str, i) or 0
        local c2 = string.byte(str, i + 1) or 0
        local c3 = string.byte(str, i + 2) or 0
        i = i + 3
        local enc1 = bit32.rshift(c1, 2)
        local enc2 = bit32.band(bit32.lshift(c1, 4), 0x30) + bit32.rshift(c2, 4)
        local enc3 = bit32.band(bit32.lshift(c2, 2), 0x3C) + bit32.rshift(c3, 6)
        local enc4 = bit32.band(c3, 0x3F)
        result = result .. string.sub(b64chars, enc1 + 1, enc1 + 1) ..
                         string.sub(b64chars, enc2 + 1, enc2 + 1)
        if i - 2 <= len then
            result = result .. string.sub(b64chars, enc3 + 1, enc3 + 1)
        else
            result = result .. "="
        end
        if i - 1 <= len then
            result = result .. string.sub(b64chars, enc4 + 1, enc4 + 1)
        else
            result = result .. "="
        end
    end
    return result
end

-- URL encoding function
local function urlEncode(str)
    if not str then return "" end
    str = string.gsub(str, "\n", "\r\n")
    str = string.gsub(str, "([^%w ])", function(c)
        return string.format("%%%02X", string.byte(c))
    end)
    str = string.gsub(str, " ", "+")
    return str
end

-- Helper function to extract values from JSON
local function getField(jsonStr, pattern, fallback)
    local match = string.match(jsonStr, pattern)
    return match or fallback
end

-- Convert VMess JSON to VMess URL
local function JsonToVmessUrl(jsonStr)
    if not jsonStr or jsonStr == "" then
        return nil, "Error: Empty JSON input"
    end

    local id       = getField(jsonStr, '"id"%s*:%s*"([^"]+)"', "")
    local address  = getField(jsonStr, '"address"%s*:%s*"([^"]+)"', "")
    local port     = tonumber(getField(jsonStr, '"port"%s*:%s*(%d+)', "443"))
    local security = getField(jsonStr, '"security"%s*:%s*"([^"]+)"', "auto")
    local alterId  = tonumber(getField(jsonStr, '"alterId"%s*:%s*(%d+)', "0"))
    local network  = getField(jsonStr, '"network"%s*:%s*"([^"]+)"', "tcp")
    local host     = getField(jsonStr, '"Host"%s*:%s*"([^"]+)"', "")
    local path     = getField(jsonStr, '"path"%s*:%s*"([^"]+)"', "/")
    local sni      = getField(jsonStr, '"serverName"%s*:%s*"([^"]+)"', "")
    local tag      = getField(jsonStr, '"tag"%s*:%s*"([^"]+)"', "VMESS")

    if id == "" or address == "" then
        return nil, "Error: Missing required fields (id or address)"
    end

    local tls = "none"
    if string.find(jsonStr, '"security"%s*:%s*"tls"') then
        tls = "tls"
    end

    local jsonConfig = string.format(
        '{"v":"2","ps":"%s","add":"%s","port":%d,"id":"%s","aid":%d,' ..
        '"scy":"%s","net":"%s","type":"none","host":"%s","path":"%s",' ..
        '"tls":"%s","sni":"%s"}',
        tag, address, port, id, alterId,
        security, network, host, path, tls, sni
    )

    return "vmess://" .. Base64Encode(jsonConfig), nil
end

-- Convert VLESS JSON to VLESS URL
local function JsonToVlessUrl(jsonStr)
    if not jsonStr or jsonStr == "" then
        return nil, "Error: Empty JSON input"
    end

    local id       = getField(jsonStr, '"id"%s*:%s*"([^"]+)"', "")
    local address  = getField(jsonStr, '"address"%s*:%s*"([^"]+)"', "")
    local port     = tonumber(getField(jsonStr, '"port"%s*:%s*(%d+)', "443"))
    local security = getField(jsonStr, '"security"%s*:%s*"([^"]+)"', "none")
    local network  = getField(jsonStr, '"network"%s*:%s*"([^"]+)"', "tcp")
    local host     = getField(jsonStr, '"Host"%s*:%s*"([^"]+)"', "")
    local path     = getField(jsonStr, '"path"%s*:%s*"([^"]+)"', "/")
    local sni      = getField(jsonStr, '"serverName"%s*:%s*"([^"]+)"', "")
    local tag      = getField(jsonStr, '"tag"%s*:%s*"([^"]+)"', "VLESS")
    local flow     = getField(jsonStr, '"flow"%s*:%s*"([^"]+)"', "")
    local encryption = getField(jsonStr, '"encryption"%s*:%s*"([^"]+)"', "none")

    if id == "" or address == "" then
        return nil, "Error: Missing required fields (id or address)"
    end

    local params = {}
    if encryption ~= "" and encryption ~= "none" then
        table.insert(params, "encryption=" .. urlEncode(encryption))
    end
    if security ~= "" and security ~= "none" then
        table.insert(params, "security=" .. urlEncode(security))
    end
    if sni ~= "" then
        table.insert(params, "sni=" .. urlEncode(sni))
    end
    if network ~= "" and network ~= "tcp" then
        table.insert(params, "type=" .. urlEncode(network))
    end
    if host ~= "" then
        table.insert(params, "host=" .. urlEncode(host))
    end
    if path ~= "" and path ~= "/" then
        table.insert(params, "path=" .. urlEncode(path))
    end
    if flow ~= "" then
        table.insert(params, "flow=" .. urlEncode(flow))
    end

    local paramStr = ""
    if #params > 0 then
        paramStr = "?" .. table.concat(params, "&")
    end

    local url = string.format("vless://%s@%s:%d%s#%s", 
        urlEncode(id), address, port, paramStr, urlEncode(tag))
    
    return url, nil
end

-- Convert Trojan JSON to Trojan URL
local function JsonToTrojanUrl(jsonStr)
    if not jsonStr or jsonStr == "" then
        return nil, "Error: Empty JSON input"
    end

    local password = getField(jsonStr, '"password"%s*:%s*"([^"]+)"', "")
    local address  = getField(jsonStr, '"address"%s*:%s*"([^"]+)"', "")
    local port     = tonumber(getField(jsonStr, '"port"%s*:%s*(%d+)', "443"))
    local security = getField(jsonStr, '"security"%s*:%s*"([^"]+)"', "tls")
    local network  = getField(jsonStr, '"network"%s*:%s*"([^"]+)"', "tcp")
    local host     = getField(jsonStr, '"Host"%s*:%s*"([^"]+)"', "")
    local path     = getField(jsonStr, '"path"%s*:%s*"([^"]+)"', "/")
    local sni      = getField(jsonStr, '"serverName"%s*:%s*"([^"]+)"', "")
    local tag      = getField(jsonStr, '"tag"%s*:%s*"([^"]+)"', "TROJAN")
    local alpn     = getField(jsonStr, '"alpn"%s*:%s*"([^"]+)"', "")

    if password == "" or address == "" then
        return nil, "Error: Missing required fields (password or address)"
    end

    local params = {}
    if security ~= "" and security ~= "tls" then
        table.insert(params, "security=" .. urlEncode(security))
    end
    if sni ~= "" then
        table.insert(params, "sni=" .. urlEncode(sni))
    end
    if network ~= "" and network ~= "tcp" then
        table.insert(params, "type=" .. urlEncode(network))
    end
    if host ~= "" then
        table.insert(params, "host=" .. urlEncode(host))
    end
    if path ~= "" and path ~= "/" then
        table.insert(params, "path=" .. urlEncode(path))
    end
    if alpn ~= "" then
        table.insert(params, "alpn=" .. urlEncode(alpn))
    end

    local paramStr = ""
    if #params > 0 then
        paramStr = "?" .. table.concat(params, "&")
    end

    local url = string.format("trojan://%s@%s:%d%s#%s", 
        urlEncode(password), address, port, paramStr, urlEncode(tag))
    
    return url, nil
end

-- Convert Shadowsocks JSON to Shadowsocks URL
local function JsonToShadowsocksUrl(jsonStr)
    if not jsonStr or jsonStr == "" then
        return nil, "Error: Empty JSON input"
    end

    local method   = getField(jsonStr, '"method"%s*:%s*"([^"]+)"', "aes-256-gcm")
    local password = getField(jsonStr, '"password"%s*:%s*"([^"]+)"', "")
    local address  = getField(jsonStr, '"address"%s*:%s*"([^"]+)"', "")
    local port     = tonumber(getField(jsonStr, '"port"%s*:%s*(%d+)', "8388"))
    local tag      = getField(jsonStr, '"tag"%s*:%s*"([^"]+)"', "SHADOWSOCKS")
    local plugin   = getField(jsonStr, '"plugin"%s*:%s*"([^"]+)"', "")
    local pluginOpts = getField(jsonStr, '"plugin_opts"%s*:%s*"([^"]+)"', "")

    if method == "" or password == "" or address == "" then
        return nil, "Error: Missing required fields (method, password or address)"
    end

    -- Encode method and password information
    local userinfo = Base64Encode(method .. ":" .. password)
    
    local params = {}
    if plugin ~= "" then
        local pluginParam = plugin
        if pluginOpts ~= "" then
            pluginParam = pluginParam .. ";" .. pluginOpts
        end
        table.insert(params, "plugin=" .. urlEncode(pluginParam))
    end

    local paramStr = ""
    if #params > 0 then
        paramStr = "?" .. table.concat(params, "&")
    end

    local url = string.format("ss://%s@%s:%d%s#%s", 
        userinfo, address, port, paramStr, urlEncode(tag))
    
    return url, nil
end

-- Function to automatically detect protocol type
local function detectProtocolType(jsonStr)
    if not jsonStr or jsonStr == "" then
        return nil
    end
    
    -- Clean text from extra spaces and newlines
    jsonStr = string.gsub(jsonStr, "%s+", " ")
    
    -- Search for unique indicators for each protocol
    
    -- Shadowsocks - contains method and password
    if string.find(jsonStr, '"method"%s*:') and string.find(jsonStr, '"password"%s*:') then
        return "Shadowsocks"
    end
    
    -- Trojan - contains password only (without method)
    if string.find(jsonStr, '"password"%s*:') and not string.find(jsonStr, '"method"%s*:') then
        return "Trojan"
    end
    
    -- VLESS - contains id and contains "encryption" or explicitly mentions vless
    if string.find(jsonStr, '"id"%s*:') and 
       (string.find(jsonStr, '"encryption"%s*:') or 
        string.find(jsonStr, '"protocol"%s*:%s*"vless"') or
        string.find(string.lower(jsonStr), 'vless')) then
        return "VLESS"
    end
    
    -- VMess - contains id and alterId or aid
    if string.find(jsonStr, '"id"%s*:') and 
       (string.find(jsonStr, '"alterId"%s*:') or string.find(jsonStr, '"aid"%s*:')) then
        return "VMess"
    end
    
    -- VMess - if it only contains id without other indicators
    if string.find(jsonStr, '"id"%s*:') then
        return "VMess"
    end
    
    return nil
end

-- Main function
local function Main()
    gg.setVisible(true)
    
    -- Request JSON configuration input
    local input = gg.prompt({"Enter JSON configuration (Protocol type will be auto-detected):"}, {""}, {"text"})
    if not input or not input[1] or input[1] == "" then
        gg.toast("No JSON input provided")
        return
    end

    -- Auto-detect protocol type
    local detectedProtocol = detectProtocolType(input[1])
    if not detectedProtocol then
        gg.alert("Error: Cannot automatically detect protocol type\nPlease check JSON format correctness")
        return
    end

    local url, err
    
    -- Convert based on detected protocol type
    if detectedProtocol == "VMess" then
        url, err = JsonToVmessUrl(input[1])
    elseif detectedProtocol == "VLESS" then
        url, err = JsonToVlessUrl(input[1])
    elseif detectedProtocol == "Trojan" then
        url, err = JsonToTrojanUrl(input[1])
    elseif detectedProtocol == "Shadowsocks" then
        url, err = JsonToShadowsocksUrl(input[1])
    end
    
    if not url then
        gg.alert("Error: " .. err)
        return
    end

    -- Copy URL to clipboard and display it
    gg.copyText(url)
    gg.alert(string.format("Protocol detected: %s\n\n%s URL:\n%s\n\nCopied to clipboard ✅", 
        detectedProtocol, detectedProtocol, url))
    gg.toast(string.format("%s URL copied successfully!", detectedProtocol))
    
    -- Success message
    LOBBY()
end

-- Success message function
function LOBBY()
    print("Script ended:\n📌 Script running successfully")
    print("𝚃𝚑𝚒𝚜 𝚂𝚌𝚛𝚒𝚙 by 🔑 🅽🅾️🅽🅰️🅼🅴 🆂🅽🅸🅵🅵 🔑 \n Group: t.me/the_Decrypte_r1 ")
    gg.skipRestoreState()
    gg.setVisible(true)
    os.exit()
end

-- Run the program
Main()