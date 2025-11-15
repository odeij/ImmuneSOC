import {
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';

export class DeepSeekApi implements ICredentialType {
	name = 'deepSeekApi';
	displayName = 'DeepSeek API';
	documentationUrl = 'https://platform.deepseek.com/docs';
	properties: INodeProperties[] = [
		{
			displayName: 'API Key',
			name: 'apiKey',
			type: 'string',
			typeOptions: {
				password: true,
			},
			default: '',
			required: true,
			description: 'Your DeepSeek API key from https://platform.deepseek.com',
		},
	];
}
