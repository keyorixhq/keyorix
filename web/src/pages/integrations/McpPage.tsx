import React from 'react';
import { HowtoPage } from './HowtoPage';

export const McpPage: React.FC = () => (
    <HowtoPage
        title="MCP"
        summary="Let an AI assistant look up secrets by reference."
        description={
            'The Keyorix MCP server lets an AI assistant such as Claude Desktop or Claude Code look up a secret by reference instead of you pasting the value into a prompt. ' +
            'It is a separate small program, keyorix-mcp, that the assistant starts on your own computer, so this server needs no setting and no restart. ' +
            "Each read is an ordinary audited read made with a machine token you control, and the assistant does see the secret's value, so give it only secrets, and a token, that you are happy for it to read."
        }
        howtoFile="howto-enable-mcp.md"
        howtoLabel="Enable the MCP server"
    />
);
