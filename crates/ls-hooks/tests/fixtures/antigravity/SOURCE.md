# Antigravity fixtures

The shape of the input (`toolCall {id, name, args}`, `lastUserInput`, the ids) and the names and arguments of
`run_command`, `read_file`, `write_file`, `edit_file`, `run_workflow` and `call_mcp_tool` are as the real `agy` 1.6.7 sent
them on Linux on 2027-01-02, with a stand-in for the model; ids and paths are made up. The same trial showed that only an answer on stdout with
exit code 0 refuses. The names `view_file`, `write_to_file`, `replace_file_content` and `read_resource` are from
<https://antigravity.google/docs/hooks> and the tool descriptions inside `agy`, not recorded.
`send_command_input`, `view_file_outline` and `view_code_item` are names inside the `agy` 1.6.7 program, which did not
offer them to the model in our trial. Their arguments follow the field names found in it, and were not recorded.
