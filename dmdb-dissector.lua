local dmdb = Proto("dmdb", "Dameng Database Protocol")

local f = {
    packet_length = ProtoField.uint32("dmdb.packet_length", "Packet Length", base.DEC),
    packet_header = ProtoField.uint32("dmdb.packet_header", "Packet Header", base.HEX),
    msg_type = ProtoField.uint32("dmdb.msg_type", "Message Type", base.DEC),
    total_length = ProtoField.uint32("dmdb.total_length", "Total Length", base.DEC),
    packet_number = ProtoField.uint8("dmdb.packet_number", "Packet Number", base.DEC),
    flags = ProtoField.uint8("dmdb.flags", "Flags", base.HEX),
    sub_type = ProtoField.uint32("dmdb.sub_type", "Sub Type", base.HEX),
    username = ProtoField.string("dmdb.username", "Username"),
    password = ProtoField.bytes("dmdb.password", "Password/Token"),
    client_ip = ProtoField.string("dmdb.client_ip", "Client IP"),
    client_version = ProtoField.string("dmdb.client_version", "Client Version"),
    server_version = ProtoField.string("dmdb.server_version", "Server Version"),
    server_name = ProtoField.string("dmdb.server_name", "Server Name"),
    db_name = ProtoField.string("dmdb.db_name", "Database Name"),
    server_ip = ProtoField.string("dmdb.server_ip", "Server IP"),
    timestamp = ProtoField.string("dmdb.timestamp", "Server Timestamp"),
    session_id = ProtoField.string("dmdb.session_id", "Session ID"),
    os_user = ProtoField.string("dmdb.os_user", "OS User"),
    os_name = ProtoField.string("dmdb.os_name", "OS Name"),
    sql_text = ProtoField.string("dmdb.sql_text", "SQL Text"),
    result_code = ProtoField.uint32("dmdb.result_code", "Result Code", base.DEC),
    column_count = ProtoField.uint32("dmdb.column_count", "Column Count", base.DEC),
    column_name = ProtoField.string("dmdb.column_name", "Column Name"),
    column_type = ProtoField.string("dmdb.column_type", "Column Type"),
    table_name = ProtoField.string("dmdb.table_name", "Table Name"),
    client_build = ProtoField.uint32("dmdb.client_build", "Client Build", base.DEC),
}

dmdb.fields = f

local data_dis = Dissector.get("data")

local msg_types = {
    [0] = "Connect",
    [1] = "Login",
    [2] = "Logout", 
    [3] = "Query",
    [4] = "Execute",
    [5] = "Prepare",
    [6] = "Fetch",
    [7] = "Free",
}

function dmdb.dissector(buffer, pinfo, tree)
    local packet_len = buffer:len()
    if packet_len < 8 then
        return data_dis:call(buffer, pinfo, tree)
    end

    local subtree = tree:add(dmdb, buffer(), "Dameng Database Protocol")

    local p_header = buffer(0, 4):uint()
    local p_sub_type = buffer(4, 4):le_uint()

    if p_header ~= 0 then
        return data_dis:call(buffer, pinfo, tree)
    end

    pinfo.cols.protocol = "DMDB"
    
    local offset = 8
    local remaining = packet_len - 8

    subtree:add(f.packet_length, buffer(0, 4))
    subtree:add(f.packet_header, buffer(4, 4))

    if remaining >= 12 then
        local msg_type = buffer(offset, 4):le_uint()
        local total_len = buffer(offset + 4, 4):le_uint()
        local pkt_num = buffer(offset + 8, 1):uint()
        local flags = 0
        if remaining >= 13 then
            flags = buffer(offset + 9, 1):uint()
        end
        local sub_type = p_sub_type & 0xFFFF

        local msg_type_str = msg_types[msg_type] or string.format("Unknown (%d)", msg_type)
        
        local sub_type_str = string.format("0x%04x", sub_type)
        if sub_type == 0x00c8 then
            sub_type_str = sub_type_str .. " (Login Request)"
        elseif sub_type == 0x00e4 then
            sub_type_str = sub_type_str .. " (Login Response)"
        elseif sub_type == 0x0030 then
            sub_type_str = sub_type_str .. " (Execute Request)"
        elseif sub_type == 0x00b1 then
            sub_type_str = sub_type_str .. " (Result Set)"
        elseif sub_type == 0x0003 then
            sub_type_str = sub_type_str .. " (Execute)"
        end
        
        pinfo.cols.info = sub_type_str

        subtree:add(f.msg_type, buffer(offset, 4)):append_text(" (" .. msg_type_str .. ")")
        subtree:add(f.total_length, buffer(offset + 4, 4))
        subtree:add(f.packet_number, buffer(offset + 8, 1))
        subtree:add(f.flags, buffer(offset + 9, 1))
        subtree:add(f.sub_type, buffer(4, 4)):append_text(" (" .. sub_type_str .. ")")

        offset = offset + 16
        remaining = remaining - 16

        if sub_type == 0x00c8 then
            parse_login_request(buffer, offset, subtree, remaining)
        elseif sub_type == 0x00e4 then
            parse_login_response(buffer, offset, subtree, remaining)
        elseif sub_type == 0x0030 then
            parse_execute_request(buffer, offset, subtree, remaining)
        elseif sub_type == 0x00b1 then
            parse_result_set(buffer, offset, subtree, remaining)
        elseif sub_type == 0x0003 or sub_type == 0x0005 then
            local sql = parse_execute(buffer, offset, subtree, remaining)
            if sql then
                pinfo.cols.info = sub_type_str .. ": " .. sql:sub(1, 50)
            end
        end
    end
end

function parse_login_request(buffer, offset, tree, remaining)
    local subtree = tree:add("Login Request Data")
    
    if remaining >= 8 then
        local client_build = buffer(offset, 4):le_uint()
        local client_ip_len = buffer(offset + 4, 4):le_uint()
        subtree:add(f.client_build, buffer(offset, 4))
        
        if remaining >= 8 + client_ip_len then
            local client_ip = buffer(offset + 8, client_ip_len):string()
            if client_ip:match("^%d+%.%d+%.%d+%.%d+$") then
                subtree:add(f.client_ip, buffer(offset + 8, client_ip_len))
            end
            offset = offset + 8 + client_ip_len
            remaining = remaining - 8 - client_ip_len
        end
    end
    
    if remaining >= 4 then
        local username_len = buffer(offset, 4):le_uint()
        if username_len > 0 and username_len < 256 and remaining >= 4 + username_len then
            local username = buffer(offset + 4, username_len):string()
            subtree:add(f.username, buffer(offset, username_len + 4))
            offset = offset + 4 + username_len
            remaining = remaining - 4 - username_len
        end
    end
    
    if remaining >= 4 then
        local ver_len = buffer(offset, 4):le_uint()
        if ver_len > 0 and ver_len < 256 and remaining >= 4 + ver_len then
            local ver = buffer(offset + 4, ver_len):string()
            if ver:match("^%d+%.%d+%.%d+%.%d+$") then
                subtree:add(f.client_version, buffer(offset, ver_len + 4))
            end
        end
    end
end

function parse_login_response(buffer, offset, tree, remaining)
    local subtree = tree:add("Login Response Data")
    
    local var_offset = offset
    
    while remaining > 8 do
        local var_len = buffer(var_offset, 4):le_uint()
        
        if var_len == 0 or var_len > remaining - 4 or var_len > 512 then
            break
        end
        
        local var_data = buffer(var_offset + 4, var_len)
        var_offset = var_offset + 4 + var_len
        remaining = remaining - 4 - var_len
        
        local s = var_data:string()
        
        if s == "DMSERVER" then
            subtree:add(f.server_name, var_data)
        elseif s == "SYSDBA" then
            subtree:add(f.username, var_data)
        elseif s:match("^::ffff:%d+%.%d+%.%d+%.%d+$") then
            subtree:add(f.server_ip, var_data)
        elseif s:match("^%d%d%d%d%-%d%d%-%d%d%s+%d%d:%d%d:%d%d$") then
            subtree:add(f.timestamp, var_data)
        elseif s:match("^%d+%.%d+%.%d+%.%d+$") then
            subtree:add(f.server_version, var_data)
        elseif s:match("^[0-9a-fA-F]+$") and #s == 32 then
            subtree:add(f.session_id, var_data)
        end
    end
end

function parse_execute_request(buffer, offset, tree, remaining)
    local subtree = tree:add("Execute Request Data")
    
    if remaining >= 4 then
        local sql_len = buffer(offset, 4):le_uint()
        if sql_len > 0 and sql_len < 10000 and remaining >= 4 + sql_len then
            local sql = buffer(offset + 4, sql_len):string()
            subtree:add(f.sql_text, buffer(offset, sql_len + 4))
        end
    end
end

function parse_execute(buffer, offset, tree, remaining)
    local subtree = tree:add("Execute Data")
    local sql_cmd = nil
    
    -- 扫描整个数据区域查找SQL语句
    local data = buffer(offset, remaining):raw()
    local sql_start = nil
    
    -- 查找常见的SQL关键字
    local keywords = {"SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "ALTER", "CREATE", "DROP"}
    for _, kw in ipairs(keywords) do
        local pos = data:find(kw)
        if pos then
            sql_start = pos
            break
        end
    end
    
    if sql_start then
        -- 找到SQL语句，查找结束位置（null字节）
        local sql_end = sql_start
        while sql_end <= remaining and data:byte(sql_end) ~= 0 do
            sql_end = sql_end + 1
        end
        
        if sql_end > sql_start then
            local sql_len = sql_end - sql_start
            if sql_len > 0 and sql_len < 10000 then
                sql_cmd = buffer(offset + sql_start - 1, sql_len):string()
                subtree:add(f.sql_text, buffer(offset + sql_start - 1, sql_len))
            end
        end
    end
    
    return sql_cmd
end

function parse_result_set(buffer, offset, tree, remaining)
    local subtree = tree:add("Result Set Data")
    
    if remaining >= 8 then
        subtree:add(f.result_code, buffer(offset, 4))
        subtree:add(f.column_count, buffer(offset + 4, 4))
        
        local col_count = buffer(offset + 4, 4):le_uint()
        local var_offset = offset + 8
        
        for i = 1, col_count do
            if remaining < var_offset - offset + 4 then break end
            
            local name_len = buffer(var_offset, 4):le_uint()
            if name_len == 0 or name_len > remaining - (var_offset - offset) - 4 or name_len > 256 then break end
            
            local name = buffer(var_offset + 4, name_len):string()
            subtree:add(f.column_name, buffer(var_offset, name_len + 4))
            
            var_offset = var_offset + 4 + name_len
            
            if remaining > var_offset - offset + 4 then
                local type_len = buffer(var_offset, 4):le_uint()
                if type_len > 0 and type_len < 64 and remaining >= var_offset - offset + 4 + type_len then
                    local col_type = buffer(var_offset + 4, type_len):string()
                    subtree:add(f.column_type, buffer(var_offset, type_len + 4))
                    var_offset = var_offset + 4 + type_len
                end
            end
        end
    end
end

local tcp_port = DissectorTable.get("tcp.port")
tcp_port:add(5236, dmdb)
